// Checked, 16-way multithreaded X25519 engine (Verilog-2001).
// One field multiplication is started EVERY clock cycle; each of 16 jobs owns every 16th slot.
// Checks (always on): ladder coherence, affine result, duplicated scalar-bit path,
// duplicated load of u, slot-count (control flow), duplicated read-out. On any failure the
// result bus is forced to zero and out_fault is raised.
// Research code: no power/EM side-channel protection; register renaming depends on the scalar.
`default_nettype none
module x25519_engine #(parameter TAGW = 16) (
  input  wire            clk, rst,
  input  wire            in_valid,
  output wire            in_ready,
  input  wire [254:0]    in_k,      // unclamped scalar, bit 255 ignored
  input  wire [254:0]    in_u,
  input  wire [TAGW-1:0] in_tag,
  output reg             out_valid,
  output reg  [TAGW-1:0] out_tag,
  output reg  [254:0]    out_data,
  output reg             out_fault
`ifdef FAULT_INJECT
  , input wire [4:0] f_site, input wire [12:0] f_bit
`endif
);
`ifdef FAULT_INJECT
  `define FX(site,w) ^ ((f_site==site) ? ({{(w-1){1'b0}},1'b1} << f_bit) : {w{1'b0}})
`else
  `define FX(site,w)
`endif
  localparam [6:0]  LOOP_PC = 7'd5;
  localparam [11:0] LAST_AGE = 12'd2838;
  localparam [254:0] PR = {255{1'b1}} - 255'd18;
  function [37:0] rom(input [6:0] pc);
    case (pc)
      7'd0: rom = 38'h2108c34011; // X1 <- u (direct from input port)
      7'd1: rom = 38'h2108c31011; // X3 <- u (separately stored copy)
      7'd2: rom = 38'h2308c30010; // X2 <- 1
      7'd3: rom = 38'h2108c32010; // Z2 <- 0
      7'd4: rom = 38'h2308c33010; // Z3 <- 1
      7'd5: rom = 38'h0020085810; // AA=(X2+Z2)^2
      7'd6: rom = 38'h00200b6810; // BB=(X2-Z2)^2
      7'd7: rom = 38'h02300a7810; // DA=(X3-Z3)(X2+Z2)
      7'd8: rom = 38'h0230098810; // CB=(X3+Z3)(X2-Z2)
      7'd9: rom = 38'h0e83a01810; // X3=(DA+CB)^2
      7'd10: rom = 38'h0e83a39810; // T=(DA-CB)^2
      7'd11: rom = 38'h0904c33810; // Z3=X1*T
      7'd12: rom = 38'h0b03430810; // X2=AA*BB
      7'd13: rom = 38'h0a69439810; // T=(AA-BB)*121665
      7'd14: rom = 38'h0a62a62818; // Z2=(AA-BB)(AA+T)
      7'd15: rom = 38'h0100c35010; // xx
      7'd16: rom = 38'h0501c36010; // zz
      7'd17: rom = 38'h0101c37010; // xz
      7'd18: rom = 38'h0500c38010; // zx
      7'd19: rom = 38'h0e83a39010; // D=(xz-zx)^2
      7'd20: rom = 38'h0a629ba010; // C=(xx-zz)^2
      7'd21: rom = 38'h0e8298b010; // B1=(xz+zx)(xx+zz)
      7'd22: rom = 38'h0b0343c010; // xx*zz
      7'd23: rom = 38'h1909c3c010; // w=4A*xx*zz
      7'd24: rom = 38'h16b8c1b010; // 2*B1
      7'd25: rom = 38'h1302439010; // D*x1
      7'd26: rom = 38'h12b2439010; // (D*x1-2B1)*x1
      7'd27: rom = 38'h190243c010; // w*x1
      7'd28: rom = 38'h12c8c39010; // difference
      7'd29: rom = 38'h12a241d014; // CHECK ladder coherence == 0
      7'd30: rom = 38'h0501435010; // z^2
      7'd31: rom = 38'h0b02c36010; // 
      7'd32: rom = 38'h0d03436010; // square x1
      7'd33: rom = 38'h0d01437010; // z^9
      7'd34: rom = 38'h0b03c38010; // z^11
      7'd35: rom = 38'h1104436010; // 
      7'd36: rom = 38'h0d03c39010; // 2^5-1
      7'd37: rom = 38'h1304c36010; // 
      7'd38: rom = 38'h0d03436040; // square x4
      7'd39: rom = 38'h0d04c3a010; // 2^10-1
      7'd40: rom = 38'h1505436010; // 
      7'd41: rom = 38'h0d03436090; // square x9
      7'd42: rom = 38'h0d0543b010; // 2^20-1
      7'd43: rom = 38'h1705c36010; // 
      7'd44: rom = 38'h0d03436130; // square x19
      7'd45: rom = 38'h0d05c36010; // 2^40-1
      7'd46: rom = 38'h0d034360a0; // square x10
      7'd47: rom = 38'h0d0543b010; // 2^50-1
      7'd48: rom = 38'h1705c36010; // 
      7'd49: rom = 38'h0d03436310; // square x49
      7'd50: rom = 38'h0d05c3c010; // 2^100-1
      7'd51: rom = 38'h1906436010; // 
      7'd52: rom = 38'h0d03436630; // square x99
      7'd53: rom = 38'h0d06436010; // 2^200-1
      7'd54: rom = 38'h0d03436320; // square x50
      7'd55: rom = 38'h0d05c36010; // 2^250-1
      7'd56: rom = 38'h0d03436050; // square x5
      7'd57: rom = 38'h0d04436010; // 1/Z2
      7'd58: rom = 38'h010343f010; // OUT=X2/Z2
      7'd59: rom = 38'h1f0143d010; // OUT*Z2
      7'd60: rom = 38'h1a0143d014; // CHECK affine result == 0
      7'd61: rom = 38'h1ef843e012; // EMIT OUT (both register-file copies compared)
      default: rom = 38'h0;
    endcase
  endfunction

  // ---- thread state: one entry per job ----
  reg [3:0] thr;
  reg [15:0] busy, err;
  reg [6:0] pc_m [0:15]; reg [6:0] rep_m [0:15]; reg [7:0] t_m [0:15]; reg [11:0] age_m [0:15];
  reg [254:0] key0 [0:15]; reg [254:0] key1 [0:15]; reg [254:0] u_m [0:15];
  reg [TAGW-1:0] tag_m [0:15];
  assign in_ready = ~busy[thr] & ~rst;
  wire accept = in_valid & in_ready;
  wire [254:0] clamped = {1'b1, in_k[253:3], 3'b000};

  // s1: state read
  reg s1_v, s1_first; reg [3:0] s1_thr; reg [6:0] s1_pc, s1_rep; reg [7:0] s1_t; reg [11:0] s1_age;
  reg [254:0] s1_k0, s1_k1, s1_u;
  always @(posedge clk) begin
    thr <= rst ? 4'd0 : thr + 4'd1;
    s1_v <= ~rst & (busy[thr] | accept); s1_first <= accept; s1_thr <= thr;
    s1_pc  <= (accept ? 7'd0   : pc_m[thr])  `FX(5'd8,7);
    s1_rep <= (accept ? 7'd0   : rep_m[thr]) `FX(5'd9,7);
    s1_t   <= (accept ? 8'd254 : t_m[thr])   `FX(5'd10,8);
    s1_age <= (accept ? 12'd0  : age_m[thr]) `FX(5'd11,12);
    s1_k0 <= (accept ? clamped : key0[thr]) `FX(5'd12,255);
    s1_k1 <= accept ? clamped : key1[thr];
    s1_u  <= accept ? in_u : u_m[thr];
    if (accept) begin key0[thr] <= clamped; key1[thr] <= clamped; u_m[thr] <= in_u; tag_m[thr] <= in_tag; end
  end

  // s2: decode, first half of the two independent scalar-bit selectors
  reg s2_v; reg [3:0] s2_thr; reg [37:0] s2_i; reg [6:0] s2_pc, s2_rep; reg [7:0] s2_t; reg [11:0] s2_age;
  reg [15:0] s2_w0, s2_w1; reg [254:0] s2_u;
  wire [255:0] k0x = {1'b0, s1_k0}, k1x = {1'b0, s1_k1};
  always @(posedge clk) begin
    s2_v <= s1_v & ~rst; s2_thr <= s1_thr; s2_i <= rom(s1_pc) `FX(5'd13,38);
    s2_pc <= s1_pc; s2_rep <= s1_rep; s2_t <= s1_t; s2_age <= s1_age; s2_u <= s1_u;
    s2_w0 <= k0x[{s1_t[7:4],4'b0} +: 16]; s2_w1 <= k1x[{s1_t[7:4],4'b0} +: 16];
  end
  // instruction fields
  wire [4:0] iA=s2_i[37:33], iB=s2_i[32:28], iC=s2_i[27:23], iD=s2_i[22:18];
  wire iSA=s2_i[17], iSC=s2_i[16]; wire [3:0] iDst=s2_i[15:12]; wire iSwp=s2_i[11];
  wire [6:0] iRep=s2_i[10:4]; wire iLoop=s2_i[3], iChk=s2_i[2], iEmit=s2_i[1], iLoad=s2_i[0];
  wire rep_done = (s2_rep + 7'd1 >= iRep);
  always @(posedge clk) begin
    if (rst) busy <= 16'd0;
    else begin
      if (accept) busy[thr] <= 1'b1;
      if (s2_v) begin
        pc_m[s2_thr]  <= !rep_done ? s2_pc : (iLoop && s2_t != 8'd0) ? LOOP_PC : s2_pc + 7'd1;
        rep_m[s2_thr] <= rep_done ? 7'd0 : s2_rep + 7'd1;
        t_m[s2_thr]   <= (iLoop && s2_t != 8'd0) ? s2_t - 8'd1 : s2_t;
        age_m[s2_thr] <= s2_age + 12'd1;
        // the slot counter also ends a job whose control flow was corrupted
        if (iEmit || s2_age >= LAST_AGE) busy[s2_thr] <= 1'b0;
      end
    end
  end

  // s3: scalar bit, operand addresses
  reg s3_v, s3_b0, s3_b1, s3_SA, s3_SC, s3_swp, s3_chk, s3_end, s3_bad, s3_load; reg [3:0] s3_thr, s3_dst;
  reg [4:0] s3_A, s3_B, s3_C, s3_D; reg [254:0] s3_u;
  always @(posedge clk) begin
    s3_v <= s2_v & ~rst; s3_thr <= s2_thr; s3_dst <= iDst; s3_A <= iA; s3_B <= iB; s3_C <= iC; s3_D <= iD;
    s3_SA <= iSA; s3_SC <= iSC; s3_swp <= iSwp; s3_chk <= iChk; s3_load <= iLoad; s3_u <= s2_u;
    s3_b0 <= s2_w0[s2_t[3:0]] `FX(5'd14,1); s3_b1 <= s2_w1[s2_t[3:0]];
    s3_end <= iEmit | (s2_age >= LAST_AGE);
    s3_bad <= iEmit ^ (s2_age == LAST_AGE);     // read-out must happen in exactly the right slot
  end
  // conditional swap by renaming: X2<->X3 and Z2<->Z3 differ only in address bit 0
  wire sw = s3_swp & s3_b0;
  function [7:0] ra(input [3:0] r, input s, input [3:0] th); ra = {r[3:1], r[0] ^ (s & (r[3:2]==2'b00)), th}; endfunction

  // register file: 16 registers x 16 threads, four read copies
  reg [254:0] rf0 [0:255]; reg [254:0] rf1 [0:255]; reg [254:0] rf2 [0:255]; reg [254:0] rf3 [0:255];
  reg [254:0] s4_A, s4_B, s4_C, s4_D, s4_u; reg s4_v, s4_SA, s4_SC, s4_chk, s4_end, s4_bad, s4_load; reg [3:0] s4_thr; reg [4:0] s4_sA, s4_sB, s4_sC, s4_sD; reg [7:0] s4_wa;
  wire wb_v; wire [7:0] wb_a; wire [254:0] wb_d;
  always @(posedge clk) begin
    s4_A <= rf0[ra(s3_A[3:0], sw, s3_thr)]; s4_B <= rf1[ra(s3_B[3:0], sw, s3_thr)];
    s4_C <= rf2[ra(s3_C[3:0], sw, s3_thr)]; s4_D <= rf3[ra(s3_D[3:0], sw, s3_thr)];
    if (wb_v) begin rf0[wb_a] <= wb_d; rf1[wb_a] <= wb_d; rf2[wb_a] <= wb_d; rf3[wb_a] <= wb_d; end
    s4_v <= s3_v & ~rst; s4_SA <= s3_SA; s4_SC <= s3_SC; s4_chk <= s3_chk; s4_end <= s3_end; s4_bad <= s3_bad; s4_load <= s3_load;
    s4_thr <= s3_thr; s4_sA <= s3_A; s4_sB <= s3_B; s4_sC <= s3_C; s4_sD <= s3_D; s4_u <= s3_u;
    s4_wa <= ra(s3_dst, sw, s3_thr);
  end
  function [254:0] opsel(input [4:0] s, input [254:0] r);
    opsel = !s[4] ? r : (s[1:0]==2'd0) ? 255'd0 : (s[1:0]==2'd1) ? 255'd1 : (s[1:0]==2'd2) ? 255'd121665 : 255'd1946648;
  endfunction
  // s5: operand select
  reg [254:0] s5_A, s5_B, s5_C, s5_D; reg s5_v, s5_SA, s5_SC, s5_chk, s5_end, s5_bad; reg [3:0] s5_thr; reg [7:0] s5_wa;
  always @(posedge clk) begin
    s5_A <= (s4_load ? s4_u : opsel(s4_sA, s4_A)) `FX(5'd1,255); s5_B <= opsel(s4_sB, s4_B); s5_C <= opsel(s4_sC, s4_C) `FX(5'd2,255); s5_D <= opsel(s4_sD, s4_D);
    s5_v <= s4_v & ~rst; s5_SA <= s4_SA; s5_SC <= s4_SC; s5_chk <= s4_chk; s5_end <= s4_end; s5_bad <= s4_bad; s5_thr <= s4_thr; s5_wa <= s4_wa;
  end
  // read-out
  reg s6_neq; reg s6_e, s6_b; reg [254:0] s6_d; reg [3:0] s6_thr;
  always @(posedge clk) begin
    s6_e <= s5_v & s5_end & ~rst; s6_b <= s5_bad; s6_neq <= (s5_A != s5_B); s6_d <= s5_A; s6_thr <= s5_thr;
    out_valid <= s6_e & ~rst; out_tag <= tag_m[s6_thr];
    out_fault <= s6_e & (s6_neq | s6_b | err[s6_thr]);
    out_data  <= (s6_e & ~(s6_neq | s6_b | err[s6_thr])) ? s6_d : 255'd0;
  end
  // arithmetic: 11 cycles from s5 to canonical result
  fe25519_mul u_mul (.clk(clk), .A(s5_A), .B(s5_B), .subAB(s5_SA), .C(s5_C), .D(s5_D), .subCD(s5_SC), .R(wb_d)
`ifdef FAULT_INJECT
    , .f_site(f_site), .f_bit(f_bit)
`endif
  );
  localparam ML = 12;
  reg [ML-1:0] dv, dc; reg [8*ML-1:0] da;
  always @(posedge clk) begin
    dv <= rst ? {ML{1'b0}} : {dv[ML-2:0], s5_v}; dc <= {dc[ML-2:0], s5_chk}; da <= {da[8*ML-9:0], s5_wa};
  end
  assign wb_v = dv[ML-1]; assign wb_a = da[8*ML-1 -: 8];
  wire [3:0] wb_t = wb_a[3:0];
  always @(posedge clk) begin
    if (rst) err <= 16'd0;
    else begin
      if (s3_v && s3_swp && (s3_b0 != s3_b1)) err[s3_thr] <= 1'b1;
      if (wb_v && dc[ML-1] && (wb_d != 255'd0)) err[wb_t] <= 1'b1;
      if (accept) err[thr] <= 1'b0;
    end
  end
endmodule

// R = (A +/- B) * (C +/- D) mod 2^255-19, canonical, fully pipelined, 150 DSP48E2 (27x18 signed).
module fe25519_mul (
  input wire clk, input wire [254:0] A, B, C, D, input wire subAB, subCD, output reg [254:0] R
`ifdef FAULT_INJECT
  , input wire [4:0] f_site, input wire [12:0] f_bit
`endif
);
  localparam [255:0] PE = {1'b0,{255{1'b1}}} - 256'd18;          // p
  // 1: signed sums in (-p,p): A-B, or A+B-p
  reg signed [255:0] sa, sc;
  always @(posedge clk) begin
    sa <= (subAB ? ({1'b0,A} - {1'b0,B}) : ({1'b0,A} + {1'b0,B} - PE)) `FX(5'd3,256);
    sc <= subCD ? ({1'b0,C} - {1'b0,D}) : ({1'b0,C} + {1'b0,D} - PE);
  end
  // 2-4: DSP input, multiply and output registers; bit 44 inverted turns signed into offset binary
  wire signed [259:0] sax = {{4{sa[255]}}, sa}; wire signed [255:0] scx = sc;
  wire [6749:0] pf;
  genvar i, j;
  generate for (i=0;i<10;i=i+1) begin: row
    for (j=0;j<15;j=j+1) begin: col
      wire signed [26:0] ai = (i==9) ? {sax[259], sax[259:234]} : {1'b0, sax[26*i +: 26]};
      wire signed [17:0] bj = (j==14) ? scx[255:238] : {1'b0, scx[17*j +: 17]};
      (* use_dsp = "yes" *) reg signed [44:0] m; reg signed [26:0] ar; reg signed [17:0] br; reg signed [44:0] pr;
      always @(posedge clk) begin ar <= ai; br <= bj; m <= ar * br; pr <= m; end
      assign pf[45*(15*i+j) +: 45] = {~pr[44], pr[43:0]};
    end
  end endgenerate
  wire [6749:0] pq = pf `FX(5'd4,6750);
  // 30 carry-free rows: every third product of a limb row is disjoint
  reg [511:0] v [0:29]; reg [511:0] l1 [0:9]; reg [511:0] l2 [0:3]; reg [511:0] l3 [0:1]; reg signed [511:0] S;
  integer a, b, g;
  always @* for (a=0;a<10;a=a+1) for (g=0;g<3;g=g+1) begin
    v[3*a+g] = 512'd0;
    for (b=g;b<15;b=b+3) v[3*a+g] = v[3*a+g] | ({467'd0, pq[45*(15*a+b) +: 45]} << (26*a+17*b));
  end
  localparam [511:0] KC = 512'hfff7fbfbfdfcfefe7f3f3f9f8fcfc7e3e3f1f0f8f87c3c3e1e0f0f078383c1e1e0f0f8787c3e3e1f1f8f8fc7e7e3f3f9f9fcfefe7f7fbfbfdffff00000000000;   // removes the 150 offsets
  always @(posedge clk) begin
    for (a=0;a<10;a=a+1) l1[a] <= v[3*a] + v[3*a+1] + v[3*a+2];
    for (a=0;a<3;a=a+1) l2[a] <= l1[3*a] + l1[3*a+1] + l1[3*a+2];
    l2[3] <= l1[9];
    l3[0] <= l2[0] + l2[1] + l2[2]; l3[1] <= l2[3] + KC;
    S <= (l3[0] + l3[1]) `FX(5'd5,512);
  end
  // reduction: 2^255 = 19. 20p keeps the first fold non-negative.
  wire signed [262:0] H = {{6{S[511]}}, S[511:255]};
  reg signed [262:0] h19; reg [260:0] lo; reg [262:0] r1; reg [255:0] r2;
  wire [255:0] r3 = r2 + 256'd19;
  wire [10:0] q19 = r1[260:255] * 5'd19;
  always @(posedge clk) begin
    h19 <= (H <<< 4) + (H <<< 1) + H; lo <= {6'd0, S[254:0]} + 261'd20 * {5'd0, PE};
    r1 <= (h19 + $signed({2'b00, lo})) `FX(5'd6,263);
    r2 <= {1'b0, r1[254:0]} + {245'd0, q19};
    R  <= (r3[255] ? r3[254:0] : r2[254:0]) `FX(5'd7,255);
  end
endmodule
`default_nettype wire
