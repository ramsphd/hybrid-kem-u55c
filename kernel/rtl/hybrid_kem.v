// Hybrid X25519MLKEM768 (TLS 1.3, RFC 10024) server-side key exchange, fail-closed.
// One pair = two checked X25519 engines + one checked ML-KEM-768 block + job controller.
// Job in (161 x 64-bit words): header (job id in bits 31:0), server X25519 secret (4), client X25519 share (4),
//                               client ML-KEM key (148), ML-KEM randomness m (4).
// Result out (149 words): header {24'd0, status, job id}, ML-KEM ciphertext (136), server X25519 share (4),
//                         ML-KEM secret (4), X25519 secret (4). If status bit 0 is clear, all data words are zero.
// status: [0] ok, [1] ML-KEM check failed, [2] malformed ML-KEM key, [3] X25519 check failed, [4] all-zero X25519 secret.
`default_nettype none
module fifo_fwft #(parameter W = 64, parameter AW = 9) (
  input wire clk, rst, input wire wr, input wire [W-1:0] wd, output wire [AW:0] cnt,
  output reg dv, output reg [W-1:0] dout, input wire pop);
  (* ram_style = "block" *) reg [W-1:0] mem [0:(1<<AW)-1]; reg [AW:0] wp, rp;
  assign cnt = wp - rp;
  wire fetch = (wp != rp) && (!dv || pop);
  always @(posedge clk) begin
    if (wr) mem[wp[AW-1:0]] <= wd;
    if (fetch) dout <= mem[rp[AW-1:0]];
    if (rst) begin wp <= 0; rp <= 0; dv <= 1'b0; end
    else begin
      if (wr) wp <= wp + 1'b1;
      if (fetch) rp <= rp + 1'b1;
      if (fetch) dv <= 1'b1; else if (pop) dv <= 1'b0;
    end
  end
endmodule

module hybrid_pair (
  input wire clk, rst,
  input wire i_dv, input wire [63:0] i_d, output wire i_pop,
  output reg o_wr, output reg [63:0] o_d, input wire o_room
`ifdef FAULT_INJECT
  , input wire [1:0] f_tgt, input wire [4:0] f_site, input wire [12:0] f_bit
`endif
);
  function [4:0] pe(input [31:0] m); integer i; begin pe = 5'd0; for (i=31;i>=0;i=i-1) if (m[i]) pe = i; end endfunction
  // ---- engines
  wire e0_rdy, e1_rdy, e0_ov, e1_ov, e0_of, e1_of; wire [15:0] e0_ot, e1_ot; wire [254:0] e0_od, e1_od;
  reg [255:0] ksh, ush; reg [4:0] cs; reg iss0, iss1;
  localparam [2:0] S_IDLE=0, S_SK=1, S_CX=2, S_DISP=3, S_KEM=4;
  reg [2:0] st; reg [7:0] ic;
  wire e0_v = (st == S_DISP) & ~iss0, e1_v = (st == S_DISP) & ~iss1;
  x25519_engine #(.TAGW(16)) eng0 (.clk(clk), .rst(rst), .in_valid(e0_v), .in_ready(e0_rdy), .in_k(ksh[254:0]), .in_u(255'd9),
    .in_tag({10'd0, cs, 1'b0}), .out_valid(e0_ov), .out_tag(e0_ot), .out_data(e0_od), .out_fault(e0_of)
`ifdef FAULT_INJECT
    , .f_site(f_tgt == 2'd1 ? f_site : 5'd0), .f_bit(f_bit)
`endif
  );
  x25519_engine #(.TAGW(16)) eng1 (.clk(clk), .rst(rst), .in_valid(e1_v), .in_ready(e1_rdy), .in_k(ksh[254:0]), .in_u(ush[254:0]),
    .in_tag({10'd0, cs, 1'b1}), .out_valid(e1_ov), .out_tag(e1_ot), .out_data(e1_od), .out_fault(e1_of)
`ifdef FAULT_INJECT
    , .f_site(f_tgt == 2'd2 ? f_site : 5'd0), .f_bit(f_bit)
`endif
  );
  wire mk_rdy, mk_ctv, mk_done, mk_bad, mk_err; wire [63:0] mk_ct; wire [255:0] mk_ss;
  wire mk_v = (st == S_KEM) & i_dv;
  mlkem768_encaps_chk mk (.clk(clk), .rst(rst), .in_valid(mk_v), .in_ready(mk_rdy), .in_data(i_d), .ct_valid(mk_ctv), .ct_data(mk_ct),
    .done(mk_done), .ss(mk_ss), .bad_ek(mk_bad), .err(mk_err)
`ifdef FAULT_INJECT
    , .f_site(f_tgt == 2'd3 ? f_site : 5'd0), .f_bit(f_bit[10:0])
`endif
  );
  // ---- job slots
  reg [31:0] busy, kd, d0, d1, kerr, kbad, f0, f1, z1;
  reg [31:0] jid [0:31]; reg [255:0] pkm [0:31]; reg [255:0] sxm [0:31]; reg [255:0] smm [0:31];
  (* ram_style = "block" *) reg [63:0] ctm [0:8191];
  reg [4:0] mks; reg [7:0] ctc;
  // ---- ingest: header, X25519 secret, client X25519 share, then dispatch, then stream the ML-KEM input
  assign i_pop = (st == S_IDLE) ? (i_dv & (busy != 32'hffffffff)) : (st == S_SK || st == S_CX) ? i_dv : (st == S_KEM) ? (i_dv & mk_rdy) : 1'b0;
  // ---- output
  localparam O_IDLE = 1'b0, O_RUN = 1'b1;
  reg ost; reg [4:0] os; reg [7:0] oc; reg ook; reg [7:0] ostat;
  reg a_v, a_ok; reg [7:0] a_i; reg [63:0] a_w, ctrd;
  wire [31:0] rdy = busy & kd & d0 & d1;
  wire [7:0] qq = oc - 8'd137; wire [1:0] q = qq[1:0];   // word inside a 4-word field
  always @(posedge clk) begin
    // ingest
    case (st)
      S_IDLE: if (i_pop) begin cs <= pe(~busy); jid[pe(~busy)] <= i_d[31:0]; st <= S_SK; ic <= 0; end
      S_SK:   if (i_pop) begin ksh <= {i_d, ksh[255:64]}; ic <= ic + 8'd1; if (ic == 8'd3) begin st <= S_CX; ic <= 0; end end
      S_CX:   if (i_pop) begin ush <= {i_d, ush[255:64]}; ic <= ic + 8'd1; if (ic == 8'd3) begin st <= S_DISP; iss0 <= 0; iss1 <= 0; end end
      S_DISP: begin
                if (e0_v & e0_rdy) iss0 <= 1'b1; if (e1_v & e1_rdy) iss1 <= 1'b1;
                if ((iss0 | (e0_v & e0_rdy)) & (iss1 | (e1_v & e1_rdy))) begin st <= S_KEM; ic <= 0; end
              end
      S_KEM:  if (i_pop) begin if (ic == 8'd0) mks <= cs; ic <= ic + 8'd1; if (ic == 8'd151) st <= S_IDLE; end
      default: st <= S_IDLE;
    endcase
    // results
    if (mk_ctv) begin ctm[{mks, ctc}] <= mk_ct; ctc <= ctc + 8'd1; end
    if (mk_done) begin smm[mks] <= mk_ss; kd[mks] <= 1'b1; kerr[mks] <= mk_err; kbad[mks] <= mk_bad; ctc <= 8'd0; end
    if (e0_ov) begin pkm[e0_ot[5:1]] <= {1'b0, e0_od}; d0[e0_ot[5:1]] <= 1'b1; f0[e0_ot[5:1]] <= e0_of; end
    if (e1_ov) begin sxm[e1_ot[5:1]] <= {1'b0, e1_od}; d1[e1_ot[5:1]] <= 1'b1; f1[e1_ot[5:1]] <= e1_of; z1[e1_ot[5:1]] <= (e1_od == 255'd0) & ~e1_of; end
    if (st == S_IDLE && i_pop) busy[pe(~busy)] <= 1'b1;
    // output: one whole result, one word per cycle (the output FIFO has room)
    ctrd <= ctm[{os, oc - 8'd1}];
    a_v <= (ost == O_RUN); a_i <= oc; a_ok <= ook;
    a_w <= (oc == 8'd0) ? {24'd0, ostat, jid[os]} : (oc < 8'd141) ? pkm[os][64*q +: 64] : (oc < 8'd145) ? smm[os][64*q +: 64] : sxm[os][64*q +: 64];
    o_wr <= a_v; o_d <= (a_i == 8'd0) ? a_w : !a_ok ? 64'd0 : (a_i <= 8'd136) ? ctrd : a_w;
    if (ost == O_IDLE) begin
      if ((rdy != 32'd0) && o_room) begin
        os <= pe(rdy); oc <= 8'd0; ost <= O_RUN;
        ook <= ~(kerr[pe(rdy)] | kbad[pe(rdy)] | f0[pe(rdy)] | f1[pe(rdy)] | z1[pe(rdy)]);
        ostat <= {3'd0, z1[pe(rdy)], f0[pe(rdy)] | f1[pe(rdy)], kbad[pe(rdy)], kerr[pe(rdy)],
                  ~(kerr[pe(rdy)] | kbad[pe(rdy)] | f0[pe(rdy)] | f1[pe(rdy)] | z1[pe(rdy)])};
      end
    end else begin
      oc <= oc + 8'd1;
      if (oc == 8'd148) begin ost <= O_IDLE; busy[os] <= 1'b0; kd[os] <= 1'b0; d0[os] <= 1'b0; d1[os] <= 1'b0; end
    end
    if (rst) begin st <= S_IDLE; ost <= O_IDLE; busy <= 0; kd <= 0; d0 <= 0; d1 <= 0; ctc <= 0; a_v <= 0; o_wr <= 0; iss0 <= 0; iss1 <= 0; end
  end
endmodule

// Card top: P pairs, a job distributor and a result collector, AXI4-Stream in and out (free-running Vitis kernel).
module hybrid_kem_top #(parameter P = 4) (
  input wire ap_clk, ap_rst_n,
  input wire [63:0] s_axis_tdata, input wire [7:0] s_axis_tkeep, input wire s_axis_tvalid, output wire s_axis_tready, input wire s_axis_tlast,
  output wire [63:0] m_axis_tdata, output wire [7:0] m_axis_tkeep, output wire m_axis_tvalid, input wire m_axis_tready, output wire m_axis_tlast
`ifdef FAULT_INJECT
  , input wire [1:0] f_tgt, input wire [4:0] f_site, input wire [12:0] f_bit
`endif
);
  reg rst; always @(posedge ap_clk) rst <= ~ap_rst_n;
  wire [9:0] icnt [0:P-1]; wire [9:0] ocnt [0:P-1]; wire [P-1:0] idv, odv, ipop; wire [63:0] idat [0:P-1]; wire [63:0] odat [0:P-1];
  wire [P-1:0] owr; wire [63:0] owd [0:P-1];
  // distributor: a whole job (161 words) goes to one pair whose input FIFO has room
  reg ds_act; reg [4:0] ds_p, ds_last; reg [7:0] ds_c; reg [4:0] ds_n; reg ds_f; integer i, j;
  always @* begin ds_f = 1'b0; ds_n = 5'd0; for (i=1;i<=P;i=i+1) begin j = (ds_last + i) % P; if (!ds_f && icnt[j] <= 10'd350) begin ds_f = 1'b1; ds_n = j; end end end
  assign s_axis_tready = ds_act;
  always @(posedge ap_clk) begin
    if (rst) begin ds_act <= 1'b0; ds_last <= P-1; ds_c <= 0; end
    else if (!ds_act) begin if (ds_f) begin ds_act <= 1'b1; ds_p <= ds_n; ds_c <= 0; end end
    else if (s_axis_tvalid) begin ds_c <= ds_c + 8'd1; if (ds_c == 8'd160) begin ds_act <= 1'b0; ds_last <= ds_p; end end
  end
  // collector: a whole result (149 words) from one pair, last word marked
  reg cs_act; reg [4:0] cs_p, cs_last; reg [7:0] cs_c; reg [4:0] cs_n; reg cs_f;
  always @* begin cs_f = 1'b0; cs_n = 5'd0; for (i=1;i<=P;i=i+1) begin j = (cs_last + i) % P; if (!cs_f && (ocnt[j] + odv[j]) >= 10'd149) begin cs_f = 1'b1; cs_n = j; end end end
  assign m_axis_tvalid = cs_act & odv[cs_p]; assign m_axis_tdata = odat[cs_p]; assign m_axis_tkeep = 8'hff; assign m_axis_tlast = (cs_c == 8'd148);
  always @(posedge ap_clk) begin
    if (rst) begin cs_act <= 1'b0; cs_last <= P-1; cs_c <= 0; end
    else if (!cs_act) begin if (cs_f) begin cs_act <= 1'b1; cs_p <= cs_n; cs_c <= 0; end end
    else if (m_axis_tvalid & m_axis_tready) begin cs_c <= cs_c + 8'd1; if (cs_c == 8'd148) begin cs_act <= 1'b0; cs_last <= cs_p; end end
  end
  genvar g;
  generate for (g=0; g<P; g=g+1) begin: pr
    fifo_fwft #(.W(64), .AW(9)) fi (.clk(ap_clk), .rst(rst), .wr(ds_act & s_axis_tvalid & (ds_p == g)), .wd(s_axis_tdata), .cnt(icnt[g]),
      .dv(idv[g]), .dout(idat[g]), .pop(ipop[g]));
    fifo_fwft #(.W(64), .AW(9)) fo (.clk(ap_clk), .rst(rst), .wr(owr[g]), .wd(owd[g]), .cnt(ocnt[g]),
      .dv(odv[g]), .dout(odat[g]), .pop(cs_act & m_axis_tready & odv[g] & (cs_p == g)));
    hybrid_pair hp (.clk(ap_clk), .rst(rst), .i_dv(idv[g]), .i_d(idat[g]), .i_pop(ipop[g]), .o_wr(owr[g]), .o_d(owd[g]), .o_room(ocnt[g] <= 10'd360)
`ifdef FAULT_INJECT
      , .f_tgt(g == 0 ? f_tgt : 2'd0), .f_site(f_site), .f_bit(f_bit)
`endif
    );
  end endgenerate
endmodule
`default_nettype wire
