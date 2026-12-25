// ML-KEM-768 encapsulation (FIPS 203) with low-cost error detection, Verilog-2001, one job at a time.
// err (valid with done): a check failed; discard the ciphertext and the secret.
// Input : 148 little-endian 64-bit words of ek, then 4 words of the random message m.
// Output: 136 words of ciphertext on ct_* (no back-pressure: the consumer must have room),
//         then `done` with the shared secret. bad_ek = a coefficient of ek was not below q.
// Research code: no power/EM side-channel protection.
`default_nettype none
`ifdef FAULT_INJECT
  `define FM(site,w) ^ ((f_site==site) ? ({{(w-1){1'b0}},1'b1} << f_bit) : {w{1'b0}})
`else
  `define FM(site,w)
`endif
module mlkem768_encaps_chk (
  input  wire         clk, rst,
  input  wire         in_valid,
  output wire         in_ready,
  input  wire [63:0]  in_data,
  output reg          ct_valid,
  output reg  [63:0]  ct_data,
  output reg          done,
  output wire [255:0] ss,
  output reg          bad_ek,
  output reg          err
`ifdef FAULT_INJECT
  , input wire [4:0] f_site, input wire [10:0] f_bit
`endif
);
  localparam [11:0] Q = 12'd3329;
  // checksum weights (chosen offline so that every intermediate value carries a nonzero weight)
  localparam [31:0] F1_P = 32'h34dcf9e8;
  localparam [383:0] G1_P = 384'h30c0930f410387503e9f9286a679dabd3a777406579870aca27b19cf589f1742454db7261822fbcb19d3a1479d831cdd;
  localparam [31:0] F2_P = 32'h736d9b58;
  localparam [383:0] G2_P = 384'h04d166cc567aae8565afe8381323329390f135e5702995e270b2549fda950078ef3a59a0b0d75ecf8a4c4637b95ff02d;
  localparam [3071:0] WN_P = 3072'h3de30e72098d60b7cd30507b8350fe19c420bec472440162c6ac83642a7c70eb9454967ab22cbc2fa53b54677d8f43f71b1668447a554e373376d650cef1d6202628929bb5c91af35713da0cc4107069748d0baacf004a9c49c1c37b5dab00093d371105b00736ec2795e0cd7b53ef054707bc779f40a66e162b9351046428f4efbae43b8418701f1a271bc0e73037691f29e466607e5aa80ba6434949b9c9c66bf517991d09ebb9ab87a734494160d8556a27776d96257d969ba0245465dc786c4c9f9a60be999272b12b96b506999d73c201148430507ba904829c1cc1894b240a43f08fc5423f514e3938fa4b2983ccc3f6572a6c8cd0463b6b64c0076e932cb6b3375201554336d8cd5a79703565c70b015f4bd9354d6a6045fb269d3b8a052332161b1c68e39659abe91dc4e98ab4ab0a859d96528e7c808d33033f7a4c696db5075aa6b56cd1867fea4f75748478fab36c4a86794829ca7cbf6058fc787a9551b91255ebbd68d6ac300c3c91d88523a1a22828350182026c75b94df9a4;
  localparam [3071:0] NI_P = 3072'h21b0e71ce3e92b534f1812689ca43286452dc962616feb30b5dc4db999f5ae5a6dbd5b2165366dcda62c646639660ccdb536b606bbbe7212ef28493abc132e65c51c98a7530f7425bed6f80efcdc7e73e12f29ea584ba7a4d2d08f3c622150bb85e39672c289ac20255fa99095d99662b2872c09242f9c8fc8b1a93522dc4fba6c71a8c36972d35a6c3d879a5b4b5788a91a1a7334c344cb083d50eec0e34f69e5ab9ed7cc12e47d52e7cb2957c3a60291cfd7c722b4a594ab750eecb236880da4a82033f088b5fc7493545434b6fc0f74427f3c9bba459f4e63f57eacd0bdf5d7aee1e290e5bdb7a787436c5f0e56a203101502a05b03f04d023038a850cb196c1b26173e5a8673c82aef8dd85e6cb11453832625b2de5bc81789a1d891dbfbc5672514909e86e48633da62c8f9195314bf149304ad46eccc2ce6ccbc8ccb0c9ecd4cb970f4e29c43d21a593cc7945a4b302805050307893e8ee91620ba2a75395e47c6edc9b9c42f64fc9f8cee1f30f03f98f513b08710e2491951ef0e1168;
  localparam [3071:0] WI_P = 3072'h1735ce90459b9375f0ba9430088621699b0d494118a7a96b31d11f50b554684437bef0b205148f1e5448c783b4ace76d60a4ed81844219f8741023fb4d6cc516d11c7fb3f030473272475e1033807e39931d4058a22ce366bc54a0b74e35425a0926255196b14cc3305ef79d16ec4ab211c78ea4162bca2d120b589bf08635b79f722c16aaeac80834295bf9da224aef43da93a1ab7d40760f5c6a814c591f53ec0cb699b38bb9935e81991c97316040ab4e92207ac0ba8568f25992350e3881ad55a47f14dd3a174d6d405b200700a15111a033f0bff62125885444731b0f7044375892713b1bc961e7abc3a4c149b26c98e87a83fd3f7a0c163b5470126e7a8507a025093c06f869bb1a6f1ab634200c4736f25d6c0853f72f3564484ce20f7f724c9631d0961103a5fca17f5adb8f9cfd3458aab57a2715568a9f3b56a71722aa35f68b4ca992fc915ee0ee656148a5285489f6fd393694ae75913de9f495047208501d4e8ca87a87b1ca7be41195b28f12793e73316c50497763096138d0;
  localparam [3071:0] MI_P = 3072'h78e6f40e78757db8287411344e521943291764b7b137f598c2fca7c4db7bbf3bb7c6bc119aa9b766d31632399d330ce7c2a35b6b65dfa117f814249dc6119732e28e4c5a2a6fc893c7737c6f866ea748711794f52c2c54ba7168afa63178b6de42f1cb3967c55616932fd4c8b2f4cb9967c41604927fdcc8cc67551a916e8fe53638dae29cc7ea2d3c9fabdbae8db3c4bc950da1a8e222658486b07760782834f956b773e60978bf297a667cba625307c9cffa647968d34a5c3b0776591b4a87525410820044c3063ab1b22a82637e6fc221a7acce5d295027387b3f5668c7096c5770f148795f5bda4421bcb06f335169968b0156ae6a06a769201cbc36e60cbc8e7b139f2d49ba641bf8aef42f9e608a29c1937ae16f2dea8c44d0ecb0fc7e62ba1372504f43724381f531cc8b0d9198e072518256a376661673ce664665864f66acdda082714e21e975349ecbd22d8da01402890203c49f47748b786515a2a4af23e9f7cce4e217b27e4fc67777a07887dafb71e6c40877a574b7786f10b4;
  function [7:0] par8(input [95:0] v); integer i; begin for (i=0;i<8;i=i+1) par8[i] = ^v[12*i +: 12]; end endfunction
  function [2:0] par3(input [47:0] v); par3 = {^v[47:32], ^v[31:16], ^v[15:0]}; endfunction
  function [3:0] par4(input [63:0] v); par4 = {^v[63:48], ^v[47:32], ^v[31:16], ^v[15:0]}; endfunction
  function [83:0] par16(input [1343:0] v); integer i; begin for (i=0;i<84;i=i+1) par16[i] = ^v[16*i +: 16]; end endfunction
  function [2:0] cbd2(input [3:0] t); case (t)
      4'h0,4'h5,4'h6,4'h9,4'ha,4'hf: cbd2 = 3'd0; 4'h1,4'h2,4'h7,4'hb: cbd2 = 3'd1; 4'h3: cbd2 = 3'd2;
      4'h4,4'h8,4'hd,4'he: cbd2 = 3'd7; default: cbd2 = 3'd6; endcase endfunction
  function [11:0] addq(input [11:0] a, input [11:0] b); reg [12:0] s; begin s = {1'b0,a} + {1'b0,b}; addq = (s >= 13'd3329) ? s - 13'd3329 : s[11:0]; end endfunction
  function [63:0] krc(input [4:0] r); case (r)
      5'd0: krc = 64'h0000000000000001;
      5'd1: krc = 64'h0000000000008082;
      5'd2: krc = 64'h800000000000808a;
      5'd3: krc = 64'h8000000080008000;
      5'd4: krc = 64'h000000000000808b;
      5'd5: krc = 64'h0000000080000001;
      5'd6: krc = 64'h8000000080008081;
      5'd7: krc = 64'h8000000000008009;
      5'd8: krc = 64'h000000000000008a;
      5'd9: krc = 64'h0000000000000088;
      5'd10: krc = 64'h0000000080008009;
      5'd11: krc = 64'h000000008000000a;
      5'd12: krc = 64'h000000008000808b;
      5'd13: krc = 64'h800000000000008b;
      5'd14: krc = 64'h8000000000008089;
      5'd15: krc = 64'h8000000000008003;
      5'd16: krc = 64'h8000000000008002;
      5'd17: krc = 64'h8000000000000080;
      5'd18: krc = 64'h000000000000800a;
      5'd19: krc = 64'h800000008000000a;
      5'd20: krc = 64'h8000000080008081;
      5'd21: krc = 64'h8000000000008080;
      5'd22: krc = 64'h0000000080000001;
      5'd23: krc = 64'h8000000080008008;
      default: krc = 64'd0; endcase endfunction
  function [1599:0] kround(input [1599:0] s, input [4:0] r);
    reg [63:0] a [0:24]; reg [63:0] d [0:24]; reg [63:0] b [0:24]; reg [63:0] c [0:4]; integer x, y;
    begin
      for (x=0;x<25;x=x+1) a[x] = s[64*x +: 64];
      for (x=0;x<5;x=x+1) c[x] = a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
      for (x=0;x<5;x=x+1) for (y=0;y<5;y=y+1) d[x+5*y] = a[x+5*y] ^ c[(x+4)%5] ^ {c[(x+1)%5][62:0], c[(x+1)%5][63]};
      b[0] = d[0];
      b[16] = {d[5][27:0], d[5][63:28]};
      b[7] = {d[10][60:0], d[10][63:61]};
      b[23] = {d[15][22:0], d[15][63:23]};
      b[14] = {d[20][45:0], d[20][63:46]};
      b[10] = {d[1][62:0], d[1][63:63]};
      b[1] = {d[6][19:0], d[6][63:20]};
      b[17] = {d[11][53:0], d[11][63:54]};
      b[8] = {d[16][18:0], d[16][63:19]};
      b[24] = {d[21][61:0], d[21][63:62]};
      b[20] = {d[2][1:0], d[2][63:2]};
      b[11] = {d[7][57:0], d[7][63:58]};
      b[2] = {d[12][20:0], d[12][63:21]};
      b[18] = {d[17][48:0], d[17][63:49]};
      b[9] = {d[22][2:0], d[22][63:3]};
      b[5] = {d[3][35:0], d[3][63:36]};
      b[21] = {d[8][8:0], d[8][63:9]};
      b[12] = {d[13][38:0], d[13][63:39]};
      b[3] = {d[18][42:0], d[18][63:43]};
      b[19] = {d[23][7:0], d[23][63:8]};
      b[15] = {d[4][36:0], d[4][63:37]};
      b[6] = {d[9][43:0], d[9][63:44]};
      b[22] = {d[14][24:0], d[14][63:25]};
      b[13] = {d[19][55:0], d[19][63:56]};
      b[4] = {d[24][49:0], d[24][63:50]};
      for (y=0;y<5;y=y+1) for (x=0;x<5;x=x+1) kround[64*(x+5*y) +: 64] = b[x+5*y] ^ (~b[(x+1)%5+5*y] & b[(x+2)%5+5*y]);
      kround[63:0] = kround[63:0] ^ krc(r);
    end
  endfunction
  // zeta table; entries 128..255 are halved for the inverse transform
  function [11:0] zrom(input [7:0] i); case (i)
      8'd0: zrom = 12'd1;
      8'd1: zrom = 12'd1729;
      8'd2: zrom = 12'd2580;
      8'd3: zrom = 12'd3289;
      8'd4: zrom = 12'd2642;
      8'd5: zrom = 12'd630;
      8'd6: zrom = 12'd1897;
      8'd7: zrom = 12'd848;
      8'd8: zrom = 12'd1062;
      8'd9: zrom = 12'd1919;
      8'd10: zrom = 12'd193;
      8'd11: zrom = 12'd797;
      8'd12: zrom = 12'd2786;
      8'd13: zrom = 12'd3260;
      8'd14: zrom = 12'd569;
      8'd15: zrom = 12'd1746;
      8'd16: zrom = 12'd296;
      8'd17: zrom = 12'd2447;
      8'd18: zrom = 12'd1339;
      8'd19: zrom = 12'd1476;
      8'd20: zrom = 12'd3046;
      8'd21: zrom = 12'd56;
      8'd22: zrom = 12'd2240;
      8'd23: zrom = 12'd1333;
      8'd24: zrom = 12'd1426;
      8'd25: zrom = 12'd2094;
      8'd26: zrom = 12'd535;
      8'd27: zrom = 12'd2882;
      8'd28: zrom = 12'd2393;
      8'd29: zrom = 12'd2879;
      8'd30: zrom = 12'd1974;
      8'd31: zrom = 12'd821;
      8'd32: zrom = 12'd289;
      8'd33: zrom = 12'd331;
      8'd34: zrom = 12'd3253;
      8'd35: zrom = 12'd1756;
      8'd36: zrom = 12'd1197;
      8'd37: zrom = 12'd2304;
      8'd38: zrom = 12'd2277;
      8'd39: zrom = 12'd2055;
      8'd40: zrom = 12'd650;
      8'd41: zrom = 12'd1977;
      8'd42: zrom = 12'd2513;
      8'd43: zrom = 12'd632;
      8'd44: zrom = 12'd2865;
      8'd45: zrom = 12'd33;
      8'd46: zrom = 12'd1320;
      8'd47: zrom = 12'd1915;
      8'd48: zrom = 12'd2319;
      8'd49: zrom = 12'd1435;
      8'd50: zrom = 12'd807;
      8'd51: zrom = 12'd452;
      8'd52: zrom = 12'd1438;
      8'd53: zrom = 12'd2868;
      8'd54: zrom = 12'd1534;
      8'd55: zrom = 12'd2402;
      8'd56: zrom = 12'd2647;
      8'd57: zrom = 12'd2617;
      8'd58: zrom = 12'd1481;
      8'd59: zrom = 12'd648;
      8'd60: zrom = 12'd2474;
      8'd61: zrom = 12'd3110;
      8'd62: zrom = 12'd1227;
      8'd63: zrom = 12'd910;
      8'd64: zrom = 12'd17;
      8'd65: zrom = 12'd2761;
      8'd66: zrom = 12'd583;
      8'd67: zrom = 12'd2649;
      8'd68: zrom = 12'd1637;
      8'd69: zrom = 12'd723;
      8'd70: zrom = 12'd2288;
      8'd71: zrom = 12'd1100;
      8'd72: zrom = 12'd1409;
      8'd73: zrom = 12'd2662;
      8'd74: zrom = 12'd3281;
      8'd75: zrom = 12'd233;
      8'd76: zrom = 12'd756;
      8'd77: zrom = 12'd2156;
      8'd78: zrom = 12'd3015;
      8'd79: zrom = 12'd3050;
      8'd80: zrom = 12'd1703;
      8'd81: zrom = 12'd1651;
      8'd82: zrom = 12'd2789;
      8'd83: zrom = 12'd1789;
      8'd84: zrom = 12'd1847;
      8'd85: zrom = 12'd952;
      8'd86: zrom = 12'd1461;
      8'd87: zrom = 12'd2687;
      8'd88: zrom = 12'd939;
      8'd89: zrom = 12'd2308;
      8'd90: zrom = 12'd2437;
      8'd91: zrom = 12'd2388;
      8'd92: zrom = 12'd733;
      8'd93: zrom = 12'd2337;
      8'd94: zrom = 12'd268;
      8'd95: zrom = 12'd641;
      8'd96: zrom = 12'd1584;
      8'd97: zrom = 12'd2298;
      8'd98: zrom = 12'd2037;
      8'd99: zrom = 12'd3220;
      8'd100: zrom = 12'd375;
      8'd101: zrom = 12'd2549;
      8'd102: zrom = 12'd2090;
      8'd103: zrom = 12'd1645;
      8'd104: zrom = 12'd1063;
      8'd105: zrom = 12'd319;
      8'd106: zrom = 12'd2773;
      8'd107: zrom = 12'd757;
      8'd108: zrom = 12'd2099;
      8'd109: zrom = 12'd561;
      8'd110: zrom = 12'd2466;
      8'd111: zrom = 12'd2594;
      8'd112: zrom = 12'd2804;
      8'd113: zrom = 12'd1092;
      8'd114: zrom = 12'd403;
      8'd115: zrom = 12'd1026;
      8'd116: zrom = 12'd1143;
      8'd117: zrom = 12'd2150;
      8'd118: zrom = 12'd2775;
      8'd119: zrom = 12'd886;
      8'd120: zrom = 12'd1722;
      8'd121: zrom = 12'd1212;
      8'd122: zrom = 12'd1874;
      8'd123: zrom = 12'd1029;
      8'd124: zrom = 12'd2110;
      8'd125: zrom = 12'd2935;
      8'd126: zrom = 12'd885;
      8'd127: zrom = 12'd2154;
      8'd128: zrom = 12'd1665;
      8'd129: zrom = 12'd2529;
      8'd130: zrom = 12'd1290;
      8'd131: zrom = 12'd3309;
      8'd132: zrom = 12'd1321;
      8'd133: zrom = 12'd315;
      8'd134: zrom = 12'd2613;
      8'd135: zrom = 12'd424;
      8'd136: zrom = 12'd531;
      8'd137: zrom = 12'd2624;
      8'd138: zrom = 12'd1761;
      8'd139: zrom = 12'd2063;
      8'd140: zrom = 12'd1393;
      8'd141: zrom = 12'd1630;
      8'd142: zrom = 12'd1949;
      8'd143: zrom = 12'd873;
      8'd144: zrom = 12'd148;
      8'd145: zrom = 12'd2888;
      8'd146: zrom = 12'd2334;
      8'd147: zrom = 12'd738;
      8'd148: zrom = 12'd1523;
      8'd149: zrom = 12'd28;
      8'd150: zrom = 12'd1120;
      8'd151: zrom = 12'd2331;
      8'd152: zrom = 12'd713;
      8'd153: zrom = 12'd1047;
      8'd154: zrom = 12'd1932;
      8'd155: zrom = 12'd1441;
      8'd156: zrom = 12'd2861;
      8'd157: zrom = 12'd3104;
      8'd158: zrom = 12'd987;
      8'd159: zrom = 12'd2075;
      8'd160: zrom = 12'd1809;
      8'd161: zrom = 12'd1830;
      8'd162: zrom = 12'd3291;
      8'd163: zrom = 12'd878;
      8'd164: zrom = 12'd2263;
      8'd165: zrom = 12'd1152;
      8'd166: zrom = 12'd2803;
      8'd167: zrom = 12'd2692;
      8'd168: zrom = 12'd325;
      8'd169: zrom = 12'd2653;
      8'd170: zrom = 12'd2921;
      8'd171: zrom = 12'd316;
      8'd172: zrom = 12'd3097;
      8'd173: zrom = 12'd1681;
      8'd174: zrom = 12'd660;
      8'd175: zrom = 12'd2622;
      8'd176: zrom = 12'd2824;
      8'd177: zrom = 12'd2382;
      8'd178: zrom = 12'd2068;
      8'd179: zrom = 12'd226;
      8'd180: zrom = 12'd719;
      8'd181: zrom = 12'd1434;
      8'd182: zrom = 12'd767;
      8'd183: zrom = 12'd1201;
      8'd184: zrom = 12'd2988;
      8'd185: zrom = 12'd2973;
      8'd186: zrom = 12'd2405;
      8'd187: zrom = 12'd324;
      8'd188: zrom = 12'd1237;
      8'd189: zrom = 12'd1555;
      8'd190: zrom = 12'd2278;
      8'd191: zrom = 12'd455;
      8'd192: zrom = 12'd1673;
      8'd193: zrom = 12'd3045;
      8'd194: zrom = 12'd1956;
      8'd195: zrom = 12'd2989;
      8'd196: zrom = 12'd2483;
      8'd197: zrom = 12'd2026;
      8'd198: zrom = 12'd1144;
      8'd199: zrom = 12'd550;
      8'd200: zrom = 12'd2369;
      8'd201: zrom = 12'd1331;
      8'd202: zrom = 12'd3305;
      8'd203: zrom = 12'd1781;
      8'd204: zrom = 12'd378;
      8'd205: zrom = 12'd1078;
      8'd206: zrom = 12'd3172;
      8'd207: zrom = 12'd1525;
      8'd208: zrom = 12'd2516;
      8'd209: zrom = 12'd2490;
      8'd210: zrom = 12'd3059;
      8'd211: zrom = 12'd2559;
      8'd212: zrom = 12'd2588;
      8'd213: zrom = 12'd476;
      8'd214: zrom = 12'd2395;
      8'd215: zrom = 12'd3008;
      8'd216: zrom = 12'd2134;
      8'd217: zrom = 12'd1154;
      8'd218: zrom = 12'd2883;
      8'd219: zrom = 12'd1194;
      8'd220: zrom = 12'd2031;
      8'd221: zrom = 12'd2833;
      8'd222: zrom = 12'd134;
      8'd223: zrom = 12'd1985;
      8'd224: zrom = 12'd792;
      8'd225: zrom = 12'd1149;
      8'd226: zrom = 12'd2683;
      8'd227: zrom = 12'd1610;
      8'd228: zrom = 12'd1852;
      8'd229: zrom = 12'd2939;
      8'd230: zrom = 12'd1045;
      8'd231: zrom = 12'd2487;
      8'd232: zrom = 12'd2196;
      8'd233: zrom = 12'd1824;
      8'd234: zrom = 12'd3051;
      8'd235: zrom = 12'd2043;
      8'd236: zrom = 12'd2714;
      8'd237: zrom = 12'd1945;
      8'd238: zrom = 12'd1233;
      8'd239: zrom = 12'd1297;
      8'd240: zrom = 12'd1402;
      8'd241: zrom = 12'd546;
      8'd242: zrom = 12'd1866;
      8'd243: zrom = 12'd513;
      8'd244: zrom = 12'd2236;
      8'd245: zrom = 12'd1075;
      8'd246: zrom = 12'd3052;
      8'd247: zrom = 12'd443;
      8'd248: zrom = 12'd861;
      8'd249: zrom = 12'd606;
      8'd250: zrom = 12'd937;
      8'd251: zrom = 12'd2179;
      8'd252: zrom = 12'd1055;
      8'd253: zrom = 12'd3132;
      8'd254: zrom = 12'd2107;
      8'd255: zrom = 12'd1077;
  endcase endfunction

  // ---------------- main sequence ----------------
  localparam [2:0] S_LOAD=0, S_NTT=1, S_TY=2, S_MAT=3, S_DRAIN=4, S_INTT=5, S_OUT=6;
  reg [2:0] ms; reg [6:0] mcnt;
  reg y_rdy, mat_done, ntt_go, ntt_inv; wire ntt_done; wire out_end;
  reg [7:0] oc;
  always @(posedge clk) begin
    ntt_go <= 1'b0;
    if (rst) begin ms <= S_LOAD; mcnt <= 0; ntt_inv <= 0; end
    else case (ms)
      S_LOAD:  if (y_rdy) begin ms <= S_NTT; ntt_go <= 1; ntt_inv <= 0; end
      S_NTT:   if (ntt_done) begin ms <= S_TY; mcnt <= 0; end
      S_TY:    begin mcnt <= mcnt + 7'd1; if (mcnt == 7'd95) begin ms <= S_MAT; mcnt <= 0; end end
      S_MAT:   if (mat_done) begin ms <= S_DRAIN; mcnt <= 0; end
      S_DRAIN: begin mcnt <= mcnt + 7'd1; if (mcnt == 7'd24) begin ms <= S_INTT; ntt_go <= 1; ntt_inv <= 1; end end
      S_INTT:  if (ntt_done) ms <= S_OUT;
      S_OUT:   if (done) ms <= S_LOAD;
      default: ms <= S_LOAD;
    endcase
  end

  // ---------------- input ----------------
  reg [7:0] lc; reg [4:0] bi; reg bfull, blast; reg [63:0] bl [0:16]; reg [255:0] mreg, rho; reg [63:0] gh; reg [1:0] gc;
  reg [16:0] blp; (* dont_touch = "true" *) reg [255:0] mreg2, rho2; reg [7:0] tramp [0:127];
  reg tw_v; reg [6:0] tw_a, tw_n; reg [95:0] tw_d; wire kabs;
  reg [95:0] tram [0:127];
  assign in_ready = (ms == S_LOAD) & (lc != 8'd152) & ~bfull & ~rst;
  wire acc_in = in_valid & in_ready;
  integer q0;
  always @(posedge clk) begin
    tw_v <= 1'b0;
    if (rst) begin lc <= 0; bi <= 0; bfull <= 0; blast <= 0; gc <= 0; tw_n <= 0; bad_ek <= 0; end
    else begin
      if (kabs) bfull <= 1'b0;
      if (done) begin lc <= 0; bi <= 0; blast <= 0; gc <= 0; tw_n <= 0; bfull <= 0; end
      if (acc_in) begin
        lc <= lc + 8'd1; if (lc == 0) bad_ek <= 1'b0;
        if (lc < 8'd148) begin
          bl[bi] <= in_data `FM(5'd9,64); blp[bi] <= ^in_data; bi <= (bi == 5'd16) ? 5'd0 : bi + 5'd1;
          if (bi == 5'd16 || lc == 8'd147) bfull <= 1'b1;
          if (lc == 8'd147) blast <= 1'b1;
        end else begin mreg <= {in_data, mreg[255:64]}; mreg2 <= {in_data, mreg2[255:64]}; end
        if (lc < 8'd144) begin
          gc <= (gc == 2'd2) ? 2'd0 : gc + 2'd1; gh <= (gc == 2'd1) ? {32'd0, in_data[63:32]} : in_data;
          tw_v <= (gc != 2'd0); tw_d <= (gc == 2'd1) ? {in_data[31:0], gh} : {in_data, gh[31:0]};
        end else if (lc < 8'd148) begin rho <= {in_data, rho[255:64]}; rho2 <= {in_data, rho2[255:64]}; end
      end
      if (tw_v) begin
        tw_n <= tw_n + 7'd1;
        for (q0=0;q0<8;q0=q0+1) if (tw_d[12*q0 +: 12] >= Q) bad_ek <= 1'b1;
      end
    end
    if (tw_v) begin tram[tw_n] <= tw_d `FM(5'd1,96); tramp[tw_n] <= par8(tw_d); end
`ifdef FAULT_INJECT
    if (f_site == 5'd15) mreg[f_bit[7:0]] <= ~mreg[f_bit[7:0]];
`endif
  end

  // ---------------- Keccak: one round per cycle ----------------
  localparam [2:0] KH=0, KG=1, KP=2, KX=3, KI=4;
  reg [2:0] km; reg krun, kfull, hfirst, hlast; reg [4:0] rnd; reg [1599:0] st; reg [255:0] hek, kss, rr;
  reg [2:0] pn; reg [1:0] xi, xj; reg sdone;
  reg [1343:0] sq; reg sqv, sqx; reg [2:0] sqid; reg [4:0] sqc; wire sq_take, sq_last;
  wire [1599:0] st2; wire [4:0] rnd2; wire [255:0] rr2, kss2; wire [2:0] pn2; wire [1:0] xi2, xj2; reg [83:0] sqp; reg e_bl, e_kec, e_sq;
  wire sqfree = ~sqv | (sq_take & sq_last);
  assign ss = kss;
  reg [1087:0] blk; integer k0;
  always @* begin
    for (k0=0;k0<17;k0=k0+1) blk[64*k0 +: 64] = bl[k0];
    if (blast) begin blk[64*12 +: 64] = 64'h06; blk[64*13 +: 192] = 192'd0; blk[64*16 +: 64] = 64'h8000000000000000; end
  end
  reg blbad; integer k1;
  always @* begin blbad = 1'b0; for (k1=0;k1<17;k1=k1+1) if ((!blast || k1 < 12) && ((^bl[k1]) != blp[k1])) blbad = 1'b1; end
  function [1599:0] f_prf(input [255:0] r, input [2:0] n); begin
    f_prf = 1600'd0; f_prf[255:0] = r; f_prf[271:256] = {8'h1f, 5'd0, n}; f_prf[1087] = 1'b1; end endfunction
  function [1599:0] f_xof(input [255:0] r, input [1:0] i, input [1:0] j); begin
    f_xof = 1600'd0; f_xof[255:0] = r; f_xof[279:256] = {8'h1f, 6'd0, j, 6'd0, i}; f_xof[1343] = 1'b1; end endfunction
  wire m_ok = (lc == 8'd152);
  assign kabs = (km == KH) & ~krun & bfull & ~(kfull & hlast);
  always @(posedge clk) begin
    mat_done <= 1'b0; e_bl <= 1'b0;
    if (sq_take) begin sq <= sqx ? {48'd0, sq[1343:48]} : {64'd0, sq[1343:64]}; sqc <= sqc + 5'd1; if (sq_last) sqv <= 1'b0; sqp <= sqx ? {3'd0, sqp[83:3]} : {4'd0, sqp[83:4]}; end
    if (krun) begin
      st <= kround(st, rnd) `FM(5'd2,1600); rnd <= rnd + 5'd1; if (rnd >= 5'd23) begin krun <= 1'b0; kfull <= 1'b1; end
    end else case (km)
      KH: if (kfull & hlast) begin
            if (m_ok) begin hek <= st[255:0]; st <= 1600'd0; st[511:0] <= {st[255:0], mreg}; st[519:512] <= 8'h06; st[575] <= 1'b1;
              krun <= 1; rnd <= 0; kfull <= 0; km <= KG; end
          end else if (bfull) begin
            st <= (hfirst ? 1600'd0 : st) ^ {512'd0, blk}; e_bl <= blbad; hfirst <= 0; hlast <= blast; krun <= 1; rnd <= 0; kfull <= 0; end
      KG: if (kfull) begin kss <= st[255:0]; rr <= st[511:256]; st <= f_prf(st[511:256], 3'd0); pn <= 0; krun <= 1; rnd <= 0; kfull <= 0; km <= KP; end
      KP: if (kfull & sqfree) begin
            sq <= st[1343:0]; sqp <= par16(st2[1343:0]); sqv <= 1; sqx <= 0; sqid <= pn; sqc <= 0; krun <= 1; rnd <= 0; kfull <= 0; pn <= pn + 3'd1;
            if (pn == 3'd6) begin km <= KX; xi <= 0; xj <= 0; st <= f_xof(rho, 2'd0, 2'd0); end else st <= f_prf(rr, pn + 3'd1);
          end
      KX: if (kfull & sqfree & ~sdone) begin sq <= st[1343:0]; sqp <= par16(st2[1343:0]); sqv <= 1; sqx <= 1; sqc <= 0; krun <= 1; rnd <= 0; kfull <= 0; end
      default: ;
    endcase
    if (km == KX && sdone) begin       // entry complete: drop surplus output, start the next one
      sqv <= 1'b0; kfull <= 0; rnd <= 0;
      if (xj == 2'd2 && xi == 2'd2) begin km <= KI; krun <= 0; mat_done <= 1'b1; end
      else begin krun <= 1; xj <= (xj == 2'd2) ? 2'd0 : xj + 2'd1; xi <= (xj == 2'd2) ? xi + 2'd1 : xi;
        st <= (xj == 2'd2) ? f_xof(rho, xi + 2'd1, 2'd0) : f_xof(rho, xi, xj + 2'd1); end
    end
    if (rst | done) begin km <= KH; krun <= 0; kfull <= 0; hfirst <= 1; hlast <= 0; sqv <= 0; rnd <= 0; end
    if (rst) st <= 1600'd0;
`ifdef FAULT_INJECT
    if (f_site == 5'd10) sq[f_bit] <= ~sq[f_bit];
`endif
  end
  // second Keccak state in its own module, kept separate through synthesis
  (* dont_touch = "true" *) keccak_dup u_kd (.clk(clk), .rst(rst), .done(done), .krun(krun), .kfull(kfull), .hlast(hlast), .hfirst(hfirst), .m_ok(m_ok),
    .bfull(bfull), .sqfree(sqfree), .sdone(sdone), .km(km), .pn(pn), .blk(blk), .mreg2(mreg2), .rho2(rho2),
    .st2(st2), .rnd2(rnd2), .pn2(pn2), .xi2(xi2), .xj2(xj2), .rr2(rr2), .kss2(kss2));
  reg [24:0] kx; reg kxc; integer k2;
  always @(posedge clk) begin
    for (k2=0;k2<25;k2=k2+1) kx[k2] <= |(st[64*k2 +: 64] ^ st2[64*k2 +: 64]);
    kxc <= (rnd != rnd2) | (pn != pn2) | (xi != xi2) | (xj != xj2);
    e_kec <= (|kx) | kxc;
    e_sq <= sq_take & (sqx ? (par3(sq[47:0]) != sqp[2:0]) : (par4(sq[63:0]) != sqp[3:0]));
  end

  // ---------------- noise sampling: 16 coefficients per cycle ----------------
  wire nz = sqv & ~sqx;
  assign sq_take = sqv & (~sqx | (ms == S_MAT));
  assign sq_last = sqx ? (sqc == 5'd27) : (sqc == 5'd15);
  function [2:0] cbd(input [3:0] t); cbd = {1'b0,{1'b0,t[0]}+{1'b0,t[1]}} - {1'b0,{1'b0,t[2]}+{1'b0,t[3]}}; endfunction
  reg nz_v; reg [2:0] nz_id; reg [3:0] nz_k; reg [47:0] nz_e; integer n0; (* dont_touch = "true" *) reg [47:0] nz_e2;
  always @(posedge clk) begin
    nz_v <= nz & ~rst; nz_id <= sqid; nz_k <= sqc[3:0];
    for (n0=0;n0<16;n0=n0+1) nz_e[3*n0 +: 3] <= cbd(sq[4*n0 +: 4]);
    for (n0=0;n0<16;n0=n0+1) nz_e2[3*n0 +: 3] <= cbd2(sq[4*n0 +: 4]);
    y_rdy <= nz_v & (nz_id == 3'd2) & (nz_k == 4'd15) & ~rst;
  end
  reg [191:0] nz_q; integer n1;
  always @* for (n1=0;n1<16;n1=n1+1) nz_q[12*n1 +: 12] = nz_e[3*n1+2] ? Q + {{9{1'b1}}, nz_e[3*n1 +: 3]} : {9'd0, nz_e[3*n1 +: 3]};
  reg [23:0] er0 [0:63]; reg [23:0] er1 [0:63]; wire [2:0] nz_ei = nz_id - 3'd3;
  wire [47:0] nz_ef = nz_e `FM(5'd3,48);
  always @(posedge clk) if (nz_v && nz_id >= 3'd3) begin er0[{nz_ei[1:0], nz_k}] <= nz_ef[23:0]; er1[{nz_ei[1:0], nz_k}] <= nz_ef[47:24]; end
  wire [83:0] SN;   // y-noise checksums (ids 0..2) and e-noise checksums (ids 3..6), from the duplicate sampler
  nsum16 #(.WN(WN_P), .NI(NI_P)) u_n (.clk(clk), .clr(rst | done), .v(nz_v), .id(nz_id), .k(nz_k), .e(nz_e2), .acc(SN));

  // ---------------- rejection sampling: 4 candidates per cycle ----------------
  reg sa_v; reg [47:0] sa_d; reg [3:0] sa_m; reg sb_v; reg [47:0] sb_d; reg [2:0] sb_n; reg [83:0] pb; reg [2:0] pc; reg [4:0] sw;
  wire [131:0] mg = {48'd0, pb} | ({84'd0, sb_d} << (7'd12 * {4'd0, pc})); wire [3:0] tot = {1'b0, pc} + {1'b0, sb_n};
  wire emit = sb_v & tot[3] & ~sdone; integer r0; reg [47:0] dn; reg [2:0] dc;
  always @* begin dn = 48'd0; dc = 3'd0; for (r0=0;r0<4;r0=r0+1) if (sa_m[r0]) begin dn = dn | ({36'd0, sa_d[12*r0 +: 12]} << (7'd12 * {4'd0, dc})); dc = dc + 3'd1; end end
  reg mf_v; reg [95:0] mf_a; reg [4:0] mf_w; reg [1:0] mf_j, mf_s;
  reg ty_v; reg [6:0] ty_a; reg [95:0] ty_d; reg [7:0] ty_p, mf_p; reg mf_isA, e_smp;
  always @(posedge clk) begin
    sa_v <= sq_take & sqx & ~sdone & ~rst; sa_d <= sq[47:0];
    for (r0=0;r0<4;r0=r0+1) sa_m[r0] <= sq[12*r0 +: 12] < Q;
    sb_v <= sa_v & ~sdone & ~rst; sb_d <= dn; sb_n <= dc;
    sdone <= emit & (sw == 5'd31) & ~rst;
    if (rst | sdone | done) begin pc <= 0; pb <= 0; sw <= 0; end
    else if (sb_v) begin pc <= tot[2:0]; pb <= (tot[3] ? {48'd0, mg[131:96]} : mg[83:0]) `FM(5'd14,84); if (emit) sw <= sw + 5'd1; end
    // multiply-accumulate feed: matrix words from the sampler, or t-hat words from memory
    ty_v <= (ms == S_TY) & ~rst; ty_a <= mcnt; ty_d <= tram[mcnt];
    mf_v <= (emit | ty_v) & ~rst; mf_a <= (ty_v ? ty_d : mg[95:0]) `FM(5'd4,96); mf_w <= ty_v ? ty_a[4:0] : sw; mf_j <= ty_v ? ty_a[6:5] : xj; mf_s <= ty_v ? 2'd3 : xi;
    ty_p <= tramp[mcnt]; mf_p <= ty_p; mf_isA <= emit & ~rst;
  end
  (* dont_touch = "true" *) reg sa_v2, sb_v2; (* dont_touch = "true" *) reg [47:0] sa_d2, sb_d2; (* dont_touch = "true" *) reg [3:0] sa_m2;
  (* dont_touch = "true" *) reg [2:0] sb_n2, pc2; (* dont_touch = "true" *) reg [83:0] pb2; (* dont_touch = "true" *) reg [4:0] sw2;
  wire [131:0] mg2 = {48'd0, pb2} | ({84'd0, sb_d2} << (7'd12 * {4'd0, pc2})); wire [3:0] tot2 = {1'b0, pc2} + {1'b0, sb_n2};
  wire emit2 = sb_v2 & tot2[3] & ~sdone; integer r1; reg [47:0] dn2; reg [2:0] dc2;
  always @* begin dn2 = 48'd0; dc2 = 3'd0; for (r1=0;r1<4;r1=r1+1) if (sa_m2[r1]) begin dn2 = dn2 | ({36'd0, sa_d2[12*r1 +: 12]} << (7'd12 * {4'd0, dc2})); dc2 = dc2 + 3'd1; end end
  (* dont_touch = "true" *) reg mf_isA2; (* dont_touch = "true" *) reg [95:0] mf_a2; (* dont_touch = "true" *) reg [4:0] mf_w2; (* dont_touch = "true" *) reg [1:0] mf_j2, mf_s2;
  always @(posedge clk) begin
    sa_v2 <= sq_take & sqx & ~sdone & ~rst; sa_d2 <= sq[47:0];
    for (r1=0;r1<4;r1=r1+1) sa_m2[r1] <= ~(sq[12*r1 +: 12] > 12'd3328);
    sb_v2 <= sa_v2 & ~sdone & ~rst; sb_d2 <= dn2; sb_n2 <= dc2;
    if (rst | sdone | done) begin pc2 <= 0; pb2 <= 0; sw2 <= 0; end
    else if (sb_v2) begin pc2 <= tot2[2:0]; pb2 <= tot2[3] ? {48'd0, mg2[131:96]} : mg2[83:0]; if (emit2) sw2 <= sw2 + 5'd1; end
    mf_isA2 <= emit2 & ~rst; mf_a2 <= mg2[95:0]; mf_w2 <= sw2; mf_j2 <= xj2; mf_s2 <= xi2;
    e_smp <= (emit != emit2) | (sw != sw2);
  end

  // ---------------- polynomial memory: 4 polynomials, two banks by address parity ----------------
  reg [95:0] pm0 [0:63]; reg [95:0] pm1 [0:63]; reg [95:0] yh0 [0:63]; reg [95:0] yh1 [0:63]; reg [7:0] yhp0 [0:63]; reg [7:0] yhp1 [0:63];
  reg w0e, w1e; reg [5:0] w0a, w1a; reg [95:0] w0d, w1d; reg [5:0] ra0, ra1; reg [95:0] rd0, rd1; reg wy;
  always @(posedge clk) begin
    if (w0e) pm0[w0a] <= w0d; if (w1e) pm1[w1a] <= w1d;
    if (wy) begin yh0[w0a] <= w0d; yh1[w1a] <= w1d; yhp0[w0a] <= par8(w0d); yhp1[w1a] <= par8(w1d); end
    rd0 <= pm0[ra0]; rd1 <= pm1[ra1];
  end

  // ---------------- NTT: 8 butterflies, polynomials interleaved layer by layer ----------------
  reg nr; reg [2:0] nl; reg [1:0] np; reg [3:0] nc; reg [4:0] nd; wire [1:0] npl = ntt_inv ? 2'd3 : 2'd2;
  wire [2:0] ns = ntt_inv ? 3'd6 - nl : nl;
  reg [4:0] nw0, nw1; reg [6:0] zb; reg [6:0] zm; integer z0;
  always @* begin
    case (ns)
      3'd0: begin nw0 = {1'b0,nc}; nw1 = {1'b1,nc}; zb = 7'd1; zm = 7'd0; end
      3'd1: begin nw0 = {nc[3],1'b0,nc[2:0]}; nw1 = {nc[3],1'b1,nc[2:0]}; zb = {5'd0,1'b1,nc[3]}; zm = 7'd1; end
      3'd2: begin nw0 = {nc[3:2],1'b0,nc[1:0]}; nw1 = {nc[3:2],1'b1,nc[1:0]}; zb = {4'd0,1'b1,nc[3:2]}; zm = 7'd3; end
      3'd3: begin nw0 = {nc[3:1],1'b0,nc[0]}; nw1 = {nc[3:1],1'b1,nc[0]}; zb = {3'd0,1'b1,nc[3:1]}; zm = 7'd7; end
      3'd4: begin nw0 = {nc,1'b0}; nw1 = {nc,1'b1}; zb = {2'd0,1'b1,nc}; zm = 7'd15; end
      3'd5: begin nw0 = {nc,1'b0}; nw1 = {nc,1'b1}; zb = {1'b0,1'b1,nc,1'b0}; zm = 7'd31; end
      default: begin nw0 = {nc,1'b0}; nw1 = {nc,1'b1}; zb = {1'b1,nc,2'b00}; zm = 7'd63; end
    endcase
  end
  reg n1v, n2v, n3v; reg [4:0] n1w0, n1w1, n2w0, n2w1; reg [2:0] n1s, n2s, n3s; reg [1:0] n1p, n2p; reg [27:0] n1z; reg [47:0] n2z;
  reg [95:0] n3a, n3b, n3z; reg n1o; reg [4:0] n1ow; reg [1:0] n1op;
  wire [95:0] n2W0 = (^n2w0) ? rd1 : rd0, n2W1 = (^n2w0) ? rd0 : rd1;
  wire oi_v; wire [1:0] oi_p; wire [4:0] oi_w;
  function [27:0] zidx(input [6:0] b, input [6:0] m, input [2:0] s, input inv); reg [6:0] t0,t1,t2,t3; begin
    t0 = b; t1 = (s == 3'd6) ? b | 7'd1 : b; t2 = (s == 3'd6) ? b | 7'd2 : (s == 3'd5) ? b | 7'd1 : b; t3 = (s == 3'd6) ? b | 7'd3 : t2;
    zidx = inv ? {t3^m, t2^m, t1^m, t0^m} : {t3,t2,t1,t0}; end endfunction
  assign ntt_done = (nd == 5'd1);
  always @(posedge clk) begin
    if (rst) begin nr <= 0; nd <= 0; nl <= 0; np <= 0; nc <= 0; end
    else begin
      if (nd != 0) nd <= nd - 5'd1;
      if (ntt_go) begin nr <= 1; nl <= 0; np <= 0; nc <= 0; end
      else if (nr) begin
        nc <= (nc + 4'd1) `FM(5'd5,4);
        if (nc == 4'd15) begin np <= np + 2'd1; if (np == npl) begin np <= 0; nl <= nl + 3'd1; if (nl == 3'd6) begin nr <= 0; nd <= 5'd18; end end end
      end
    end
    n1v <= nr & ~rst; n1w0 <= nw0; n1w1 <= nw1; n1s <= ns; n1p <= np; n1z <= zidx(zb, zm, ns, ntt_inv);
    if (nr) begin ra0 <= {np, (^nw0) ? nw1[4:1] : nw0[4:1]}; ra1 <= {np, (^nw0) ? nw0[4:1] : nw1[4:1]}; end
    else begin ra0 <= {oi_p, oi_w[4:1]}; ra1 <= {oi_p, oi_w[4:1]}; end
    n2v <= n1v & ~rst; n2w0 <= n1w0; n2w1 <= n1w1; n2s <= n1s; n2p <= n1p;
    for (z0=0;z0<4;z0=z0+1) n2z[12*z0 +: 12] <= zrom({ntt_inv, n1z[7*z0 +: 7]});
    n3v <= n2v & ~rst; n3s <= n2s;
    for (z0=0;z0<4;z0=z0+1) n3z[24*z0 +: 24] <= {2{n2z[12*z0 +: 12]}};
    case (n2s)
      3'd5: begin n3a <= {n2W1[47:0], n2W0[47:0]}; n3b <= {n2W1[95:48], n2W0[95:48]}; end
      3'd6: begin n3a <= {n2W1[71:48], n2W1[23:0], n2W0[71:48], n2W0[23:0]}; n3b <= {n2W1[95:72], n2W1[47:24], n2W0[95:72], n2W0[47:24]}; end
      default: begin n3a <= n2W0; n3b <= n2W1; end
    endcase
  end
  wire [95:0] ba, bb; genvar g;
  generate for (g=0;g<8;g=g+1) begin: bf
    butterfly u (.clk(clk), .inv(ntt_inv), .a(n3a[12*g +: 12]), .b(n3b[12*g +: 12]), .z(n3z[12*g +: 12]), .x(ba[12*g +: 12]), .y(bb[12*g +: 12]));
  end endgenerate
  localparam BL = 11;    // n2 control -> butterfly output
  reg [BL-1:0] dvv; reg [15*BL-1:0] dcc;
  always @(posedge clk) begin dvv <= rst ? {BL{1'b0}} : {dvv[BL-2:0], n2v}; dcc <= {dcc[15*BL-16:0], n2p, n2s, n2w0, n2w1}; end
  wire bv = dvv[BL-1]; wire [1:0] bp; wire [2:0] bs; wire [4:0] bw0, bw1; assign {bp, bs, bw0, bw1} = dcc[15*BL-1 -: 15];
  reg [95:0] bW0, bW1;
  always @* case (bs)
    3'd5: begin bW0 = {bb[47:0], ba[47:0]}; bW1 = {bb[95:48], ba[95:48]}; end
    3'd6: begin bW0 = {bb[47:24], ba[47:24], bb[23:0], ba[23:0]}; bW1 = {bb[95:72], ba[95:72], bb[71:48], ba[71:48]}; end
    default: begin bW0 = ba; bW1 = bb; end
  endcase
  // memory write port: noise, NTT or accumulated products (never at the same time)
  wire mr_v; wire [4:0] mr_w; wire [1:0] mr_s; wire [95:0] mr_d;
  wire nzy = nz_v & (nz_id < 3'd3); wire nzp = ^nz_k;
  always @(posedge clk) begin
    w0e <= ~rst & (nzy | bv | (mr_v & ~(^mr_w))); w1e <= ~rst & (nzy | bv | (mr_v & (^mr_w)));
    wy <= bv & ~ntt_inv & (bs == 3'd6) & ~rst;
    if (nzy) begin w0a <= {nz_id[1:0], nz_k}; w1a <= {nz_id[1:0], nz_k}; w0d <= nzp ? nz_q[191:96] : nz_q[95:0]; w1d <= nzp ? nz_q[95:0] : nz_q[191:96]; end
    else if (bv) begin w0a <= {bp, (^bw0) ? bw1[4:1] : bw0[4:1]}; w1a <= {bp, (^bw0) ? bw0[4:1] : bw1[4:1]}; w0d <= ((^bw0) ? bW1 : bW0) `FM(5'd6,96); w1d <= (^bw0) ? bW0 : bW1; end
    else begin w0a <= {mr_s, mr_w[4:1]}; w1a <= {mr_s, mr_w[4:1]}; w0d <= mr_d; w1d <= mr_d; end
  end

  // ---------------- multiply-accumulate in the NTT domain: 4 coefficient pairs per cycle ----------------
  reg m1v; reg [95:0] m1a, m1y0, m1y1; reg [4:0] m1w; reg [1:0] m1j, m1s; reg [47:0] m1g;
  reg [7:0] m1p, m1yp0, m1yp1; reg m1isA, e_par, e_dup; (* dont_touch = "true" *) reg m1isA2; (* dont_touch = "true" *) reg [95:0] m1a2;
  (* dont_touch = "true" *) reg [4:0] m1w2; (* dont_touch = "true" *) reg [1:0] m1j2, m1s2;
  function [11:0] negq(input [11:0] x); negq = Q - x; endfunction
  wire [11:0] gz0 = zrom({2'b01, mf_w, 1'b0}), gz1 = zrom({2'b01, mf_w, 1'b1});
  always @(posedge clk) begin
    m1v <= mf_v & ~rst; m1a <= mf_a; m1w <= mf_w; m1j <= mf_j; m1s <= mf_s;
    m1y0 <= yh0[{mf_j, mf_w[4:1]}]; m1y1 <= yh1[{mf_j, mf_w[4:1]}]; m1yp0 <= yhp0[{mf_j, mf_w[4:1]}]; m1yp1 <= yhp1[{mf_j, mf_w[4:1]}];
    m1p <= mf_p; m1isA <= mf_isA; m1isA2 <= mf_isA2; m1a2 <= mf_a2; m1w2 <= mf_w2; m1j2 <= mf_j2; m1s2 <= mf_s2; m1g <= {negq(gz1), gz1, negq(gz0), gz0};
  end
  wire [95:0] m1y = (^m1w) ? m1y1 : m1y0; wire [95:0] mc;
  wire [7:0] m1yp = (^m1w) ? m1yp1 : m1yp0;
  always @(posedge clk) begin
    e_par <= m1v & ((par8(m1y) != m1yp) | (~m1isA & (par8(m1a) != m1p)));
    e_dup <= (m1isA != m1isA2) | (m1isA & ((m1a != m1a2) | (m1w != m1w2) | (m1j != m1j2) | (m1s != m1s2)));
  end
  wire [35:0] S2;   // y-hat checksums, read once each while the t-hat row is multiplied
  wsum_g #(.F(F1_P), .G(G1_P), .NR(3)) u_s2 (.clk(clk), .clr(rst | done), .v(m1v & (m1s == 2'd3)), .row(m1j), .w(m1w), .x(m1y), .acc(S2));
  wire [3:0] bme;
`ifdef FAULT_INJECT
  wire [95:0] fo12 = (f_site == 5'd12) ? (96'd1 << f_bit) : 96'd0;
  wire [95:0] fp16 = (f_site == 5'd16) ? (96'd1 << f_bit) : 96'd0;
`endif
  generate for (g=0;g<4;g=g+1) begin: bm
    basemul u (.clk(clk), .vin(m1v), .a0(m1a[24*g +: 12]), .a1(m1a[24*g+12 +: 12]), .b0(m1y[24*g +: 12]), .b1(m1y[24*g+12 +: 12]), .g(m1g[12*g +: 12]), .c0(mc[24*g +: 12]), .c1(mc[24*g+12 +: 12]), .e(bme[g])
`ifdef FAULT_INJECT
      , .fo(fo12[24*g +: 24]), .fp(fp16[24*g +: 24])
`endif
    );
  end endgenerate
  localparam CL = 17;
  reg [CL-1:0] cv; reg [9*CL-1:0] cc; reg [95:0] ac [0:31]; reg [95:0] acr;
  always @(posedge clk) begin cv <= rst ? {CL{1'b0}} : {cv[CL-2:0], m1v}; cc <= {cc[9*CL-10:0], m1s, m1j, m1w}; acr <= ac[cc[9*(CL-1)-5 -: 5]]; end
  wire [1:0] ms_, mj_; wire [4:0] mw_; assign {ms_, mj_, mw_} = cc[9*CL-1 -: 9];
  reg [95:0] msum; integer a0; reg [12:0] at;
  always @* for (a0=0;a0<8;a0=a0+1) begin at = {1'b0, mc[12*a0 +: 12]} + ((mj_ == 0) ? 13'd0 : {1'b0, acr[12*a0 +: 12]}); msum[12*a0 +: 12] = (at >= {1'b0,Q}) ? at - {1'b0,Q} : at[11:0]; end
  reg mrv; reg [4:0] mrw; reg [1:0] mrs; reg [95:0] mrd; reg acw;
  always @(posedge clk) begin
    acw <= cv[CL-1]; mrv <= cv[CL-1] & (mj_ == 2'd2) & ~rst; mrw <= mw_; mrs <= ms_; mrd <= msum `FM(5'd7,96);
    if (acw) ac[mrw] <= mrd;
  end
  assign mr_v = mrv; assign mr_w = mrw; assign mr_s = mrs; assign mr_d = mrd;
  // products checksum (weights on the inverse-NTT input), with its own copy of the row and word index
  (* dont_touch = "true" *) reg [CL-1:0] s3v; (* dont_touch = "true" *) reg [7*CL-1:0] s3c; wire [47:0] S3;
  always @(posedge clk) begin s3v <= rst ? {CL{1'b0}} : {s3v[CL-2:0], m1v}; s3c <= {s3c[7*CL-8:0], m1s, m1w}; end
  wsum_w #(.WI(WI_P)) u_s3 (.clk(clk), .clr(rst | done), .v(s3v[CL-1]), .row(s3c[7*CL-1 -: 2]), .w(s3c[7*CL-3 -: 5]), .x(mc), .acc(S3));

  // ---------------- add noise and message, compress, pack ----------------
  reg o0v; reg [2:0] og; reg [1:0] op; reg [4:0] ow;      // u: 4 words every 5 cycles, v: every cycle
  wire oslot = (op == 2'd3) | (og != 3'd4);
  assign oi_v = o0v & oslot; assign oi_p = op; assign oi_w = ow;
  reg o1v, o2v, o3v, o4v, o5v, o6v; reg [1:0] o1p, o2p, o3p, o4p, o5p, o6p; reg [4:0] o1w, o2w; reg [4:0] o3w, o4w, o5w; reg [7:0] o3m2; reg [95:0] o6x, o5n; reg [87:0] o6n;
  reg [23:0] o2e; reg [95:0] o3x; reg [23:0] o3e; reg [7:0] o3m; reg [103:0] o4s; reg [95:0] o5x; reg [8*11-1:0] o6t; integer p0;
  wire [95:0] o2x = (^o2w) ? rd1 : rd0;
  reg [12:0] oa;
  always @(posedge clk) begin
    if (rst) begin o0v <= 0; og <= 0; op <= 0; ow <= 0; end
    else if (ms == S_INTT && ntt_done) begin o0v <= 1; og <= 0; op <= 0; ow <= 0; end
    else if (o0v) begin
      og <= (op == 2'd3 || og == 3'd4) ? 3'd0 : og + 3'd1;
      if (oslot) begin ow <= ow + 5'd1; if (ow == 5'd31) begin op <= op + 2'd1; if (op == 2'd3) o0v <= 0; end end
    end
    o1v <= oi_v & ~rst; o1p <= op; o1w <= ow;
    o2v <= o1v & ~rst; o2p <= o1p; o2w <= o1w; o2e <= o1w[0] ? er1[{o1p, o1w[4:1]}] : er0[{o1p, o1w[4:1]}];
    o3v <= o2v & ~rst; o3p <= o2p; o3x <= o2x; o3e <= o2e; o3m <= (o2p == 2'd3) ? mreg[{o2w, 3'b000} +: 8] : 8'd0;
    o3w <= o2w; o4w <= o3w; o5w <= o4w; o3m2 <= (o2p == 2'd3) ? mreg2[{o2w, 3'b000} +: 8] : 8'd0; o6x <= o5x;
    o4v <= o3v & ~rst; o4p <= o3p; o5v <= o4v & ~rst; o5p <= o4p; o6v <= o5v & ~rst; o6p <= o5p;
    for (p0=0;p0<8;p0=p0+1) begin
      // adding q or (q+1)/2 keeps the sum positive and below 2q+3
      o4s[13*p0 +: 13] <= {1'b0, o3x[12*p0 +: 12]} + {{10{o3e[3*p0+2]}}, o3e[3*p0 +: 3]} + (o3m[p0] ? 13'd1665 : 13'd3329);
      oa = (o4s[13*p0 +: 13] >= 13'd6658) ? o4s[13*p0 +: 13] - 13'd6658 : (o4s[13*p0 +: 13] >= 13'd3329) ? o4s[13*p0 +: 13] - 13'd3329 : o4s[13*p0 +: 13];
      o5n[12*p0 +: 12] = oa[11:0];
      o6n[11*p0 +: 11] = (o5p == 2'd3) ? (o5x[12*p0 +: 12] * 32'd315 + 32'd32701) >> 16 : (o5x[12*p0 +: 12] * 32'd161271 + 32'd261911) >> 19;
    end
    o5x <= o5n `FM(5'd11,96); o6t <= o6n `FM(5'd13,88);
  end
  reg [79:0] o6d; integer p1;
  always @* begin o6d = 80'd0; for (p1=0;p1<8;p1=p1+1) if (o6p == 2'd3) o6d[4*p1 +: 4] = o6t[11*p1 +: 4]; else o6d[10*p1 +: 10] = o6t[11*p1 +: 10]; end
  // compression check: x must lie in the interval that maps to t
  reg c7v, e_cmp; reg [22:0] c7u [0:7]; reg [22:0] c7t [0:7]; reg [10:0] tt; integer p2;
  always @(posedge clk) begin
    c7v <= o6v & ~rst;
    for (p2=0;p2<8;p2=p2+1) begin
      c7u[p2] <= ((o6p == 2'd3) ? ({11'd0, o6x[12*p2 +: 12]} << 4) : ({11'd0, o6x[12*p2 +: 12]} << 10)) + 23'd1664;
      tt = o6t[11*p2 +: 11];
      c7t[p2] <= ({12'd0, tt} << 11) + ({12'd0, tt} << 10) + ({12'd0, tt} << 8) + {12'd0, tt};
    end
    e_cmp <= 1'b0;
    if (c7v) for (p2=0;p2<8;p2=p2+1) if ((c7u[p2] < c7t[p2]) || (c7u[p2] - c7t[p2] >= 23'd3329)) e_cmp <= 1'b1;
  end
  wire [47:0] S4, S5; wire [11:0] SM;
  wsum_g #(.F(F2_P), .G(G2_P), .NR(4)) u_s4 (.clk(clk), .clr(rst | done), .v(o3v), .row(o3p), .w(o3w), .x(o3x), .acc(S4));
  wsum_g #(.F(F2_P), .G(G2_P), .NR(4)) u_s5 (.clk(clk), .clr(rst | done), .v(o5v), .row(o5p), .w(o5w), .x(o5x), .acc(S5));
  msum #(.MI(MI_P)) u_m (.clk(clk), .clr(rst | done), .v(o3v & (o3p == 2'd3)), .w(o3w), .m(o3m2), .acc(SM));
  reg [63:0] gb; reg [2:0] gn; reg [7:0] cn;               // gn: stored bits / 16
  wire [3:0] gt = {1'b0, gn} + (!o6v ? 4'd0 : (o6p == 2'd3) ? 4'd2 : 4'd5);
  wire [143:0] gw = {80'd0, gb} | (o6v ? ({64'd0, o6d} << {gn, 4'd0}) : 144'd0); wire gemit = (gt >= 4'd4);
  reg pk_fin; (* dont_touch = "true" *) reg [63:0] gb2; (* dont_touch = "true" *) reg [2:0] gn2; (* dont_touch = "true" *) reg [7:0] cn2;
  (* dont_touch = "true" *) reg ct_valid2; (* dont_touch = "true" *) reg [63:0] ct_data2; reg e_pk;
  wire [3:0] gt2 = {1'b0, gn2} + (!o6v ? 4'd0 : (o6p == 2'd3) ? 4'd2 : 4'd5);
  wire [143:0] gw2 = {80'd0, gb2} | (o6v ? ({64'd0, o6d} << {gn2, 4'd0}) : 144'd0); wire gemit2 = (gt2 >= 4'd4);
  always @(posedge clk) begin
    ct_valid <= 1'b0; pk_fin <= 1'b0; ct_valid2 <= 1'b0;
    if (rst | done) begin gn <= 0; gb <= 0; cn <= 0; gn2 <= 0; gb2 <= 0; cn2 <= 0; end
    else begin
      gn <= gemit ? gt - 4'd4 : gt; gb <= gemit ? gw[127:64] : gw[63:0];
      if (gemit) begin ct_valid <= 1; ct_data <= gw[63:0] `FM(5'd8,64); cn <= cn + 8'd1; if (cn == 8'd135) pk_fin <= 1'b1; end
      gn2 <= gemit2 ? gt2 - 4'd4 : gt2; gb2 <= gemit2 ? gw2[127:64] : gw2[63:0];
      if (gemit2) begin ct_valid2 <= 1; ct_data2 <= gw2[63:0]; cn2 <= cn2 + 8'd1; end
    end
    e_pk <= (ct_valid != ct_valid2) | (ct_valid & (ct_data != ct_data2)) | (cn != cn2);
  end
  // end of job: compare the checksums, then report
  reg fin; reg [5:0] fc; reg okN, okI, okO, okK; reg errs;
  always @(posedge clk) begin
    done <= 1'b0;
    if (rst) begin fin <= 0; fc <= 0; end
    else if (pk_fin) begin fin <= 1; fc <= 0; end
    else if (fin) begin
      fc <= fc + 6'd1;
      if (fc == 6'd36) begin
        okN <= (SN[11:0] == S2[11:0]) && (SN[23:12] == S2[23:12]) && (SN[35:24] == S2[35:24]);
        okI <= (S3 == S4);
        okO <= (S5[11:0] == addq(S4[11:0], SN[47:36])) && (S5[23:12] == addq(S4[23:12], SN[59:48])) &&
               (S5[35:24] == addq(S4[35:24], SN[71:60])) && (S5[47:36] == addq(addq(S4[47:36], SN[83:72]), SM));
        okK <= (kss == kss2);
      end
      if (fc == 6'd38) begin fin <= 0; done <= 1'b1; err <= errs | ~(okN & okI & okO & okK); end
    end
    if (rst | done | (acc_in && lc == 8'd0)) errs <= 1'b0;
    else errs <= errs | e_bl | e_kec | e_sq | e_smp | e_par | e_dup | (|bme) | e_cmp | e_pk;
  end
endmodule

// c < 2*3329^2 -> r = c mod 3329 and qt = c div 3329, 5 cycles, no DSP
module red3329 (input wire clk, input wire [24:0] c, output reg [11:0] r, output reg [12:0] qt);
  reg [37:0] s1; reg [31:0] s2; reg [24:0] c1; reg [12:0] c2, qh, cq, m1, d, qh3, qh4;
  wire [38:0] pr = {1'b0, s1} - {7'd0, s2};
  always @(posedge clk) begin
    s1 <= {1'b0, c, 12'd0} + {3'd0, c, 10'd0}; s2 <= {1'b0, c, 6'd0} + {3'd0, c, 4'd0} + {7'd0, c}; c1 <= c;
    qh <= pr[36:24]; c2 <= c1[12:0];
    cq <= c2 - qh; m1 <= {qh[1:0], 11'd0} + {qh[2:0], 10'd0} + {qh[4:0], 8'd0}; qh3 <= qh;
    d <= cq - m1; qh4 <= qh3;
    r <= (d >= 13'd3329) ? d - 13'd3329 : d[11:0]; qt <= qh4 + ((d >= 13'd3329) ? 13'd1 : 13'd0);
  end
endmodule

// forward: x=a+zb, y=a-zb.  inverse: x=(a+b)/2, y=z(b-a) with halved z.  10 cycles.
module butterfly (input wire clk, inv, input wire [11:0] a, b, z, output reg [11:0] x, y);
  localparam [12:0] Q = 13'd3329;
  wire [12:0] sb = {1'b0,b} - {1'b0,a}; wire [12:0] ab = {1'b0,a} + {1'b0,b};
  wire [12:0] abr = (ab >= Q) ? ab - Q : ab; wire [12:0] abh = abr[0] ? abr + Q : abr;
  reg [11:0] m, zz, m2, z2; reg [11:0] u; (* use_dsp = "yes" *) reg [23:0] p; reg [23:0] p2; wire [11:0] t; reg [95:0] ud;
  red3329 r (.clk(clk), .c({1'b0, p2}), .r(t));
  wire [11:0] ue = ud[95:84]; wire [12:0] s = {1'b0,ue} + {1'b0,t}; wire [12:0] e = {1'b0,ue} - {1'b0,t};
  always @(posedge clk) begin
    m <= inv ? (sb[12] ? sb + Q : sb) : b; zz <= z; u <= inv ? abh[12:1] : a;
    m2 <= m; z2 <= zz; p <= m2 * z2; p2 <= p; ud <= {ud[83:0], u};
    x <= inv ? ue : (s >= Q) ? s - Q : s[11:0]; y <= inv ? t : e[12] ? e + Q : e[11:0];
  end
endmodule

// (a0+a1X)(b0+b1X) mod X^2-g, 17 cycles; e: a mod-7 residue check failed (c = qt*q + r, q = 4 mod 7)
module basemul (input wire clk, input wire vin, input wire [11:0] a0, a1, b0, b1, g, output wire [11:0] c0, c1, output reg e
`ifdef FAULT_INJECT
  , input wire [23:0] fo, input wire [23:0] fp
`endif
);
  function [2:0] m7(input [12:0] v); reg [5:0] s; reg [3:0] t; begin
    s = v[2:0] + v[5:3] + v[8:6] + v[11:9] + {2'b0, v[12]}; t = s[2:0] + s[5:3]; t = t[2:0] + t[3]; m7 = (t >= 4'd7) ? t - 4'd7 : t[2:0]; end endfunction
  function [2:0] mm7(input [2:0] a, input [2:0] b); reg [5:0] p; begin p = a * b; mm7 = m7({7'd0, p}); end endfunction
  function [2:0] ad7(input [2:0] a, input [2:0] b); reg [3:0] s; begin s = a + b; ad7 = (s >= 4'd7) ? s - 4'd7 : s[2:0]; end endfunction
  reg [11:0] A0, A1, B0, B1; (* use_dsp = "yes" *) reg [23:0] p00, p11, p01, p10; reg [23:0] q00, q11, q01, q10;
  wire [11:0] x, c0r, c1r; wire [12:0] qx, q0, q1; reg [11:0] xr, gr; (* use_dsp = "yes" *) reg [23:0] pg; reg [23:0] qg; reg [24:0] s0, s1;
  reg [12*8-1:0] gd; reg [24*8-1:0] d0; reg [25*8-1:0] d1;
  red3329 r11 (.clk(clk), .c({1'b0, q11}), .r(x), .qt(qx)); red3329 r0 (.clk(clk), .c(s0), .r(c0r), .qt(q0)); red3329 r1 (.clk(clk), .c(s1), .r(c1r), .qt(q1));
`ifdef FAULT_INJECT
  assign c0 = c0r ^ fo[11:0]; assign c1 = c1r ^ fo[23:12];
`else
  assign c0 = c0r; assign c1 = c1r;
`endif
  always @(posedge clk) begin
    A0 <= a0; A1 <= a1; B0 <= b0; B1 <= b1;
`ifdef FAULT_INJECT
    p00 <= (A0*B0) ^ fp;
`else
    p00 <= A0*B0;
`endif
    p11 <= A1*B1; p01 <= A0*B1; p10 <= A1*B0; q00 <= p00; q11 <= p11; q01 <= p01; q10 <= p10;
    gd <= {gd[12*7-1:0], g}; xr <= x; gr <= gd[12*8-1 -: 12]; pg <= xr*gr; qg <= pg;
    d0 <= {d0[24*7-1:0], q00}; d1 <= {d1[25*7-1:0], {1'b0,q01}+{1'b0,q10}};
    s0 <= {1'b0, d0[24*8-1 -: 24]} + {1'b0, qg}; s1 <= d1[25*8-1 -: 25];
  end
  reg [2:0] rp00, rp11, rp01, rq00, rq11, rq01, rpg, rqg, rs0, rs1; reg [3*8-1:0] rd0, rd1; reg [3*5-1:0] rdx, rd0b, rd1b; reg ex, e0, e1; reg [16:0] vd;
  always @(posedge clk) begin
    rp00 <= mm7(m7({1'b0,A0}), m7({1'b0,B0})); rp11 <= mm7(m7({1'b0,A1}), m7({1'b0,B1}));
    rp01 <= ad7(mm7(m7({1'b0,A0}), m7({1'b0,B1})), mm7(m7({1'b0,A1}), m7({1'b0,B0})));
    rq00 <= rp00; rq11 <= rp11; rq01 <= rp01; vd <= {vd[15:0], vin};
    rdx <= {rdx[3*4-1:0], rq11}; rd0 <= {rd0[3*7-1:0], rq00}; rd1 <= {rd1[3*7-1:0], rq01};
    rpg <= mm7(m7({1'b0,xr}), m7({1'b0,gr})); rqg <= rpg;
    rs0 <= ad7(rd0[3*8-1 -: 3], rqg); rs1 <= rd1[3*8-1 -: 3];
    rd0b <= {rd0b[3*4-1:0], rs0}; rd1b <= {rd1b[3*4-1:0], rs1};
    ex <= vd[7] & (ad7(m7({1'b0,x}),  mm7(3'd4, m7(qx))) != rdx[3*5-1 -: 3]);
    e0 <= vd[16] & (ad7(m7({1'b0,c0}), mm7(3'd4, m7(q0))) != rd0b[3*5-1 -: 3]);
    e1 <= vd[16] & (ad7(m7({1'b0,c1}), mm7(3'd4, m7(q1))) != rd1b[3*5-1 -: 3]);
    e <= ex | e0 | e1;
  end
endmodule

// weighted sum of 8 lanes with lane weights F (small constants) and word weights G, accumulated mod q per row
module wsum_g #(parameter [31:0] F = 32'h0, parameter [383:0] G = 384'h0, parameter NR = 4) (
  input wire clk, clr, v, input wire [1:0] row, input wire [4:0] w, input wire [95:0] x, output wire [12*NR-1:0] acc);
  function [11:0] addq(input [11:0] a, input [11:0] b); reg [12:0] s; begin s = {1'b0,a} + {1'b0,b}; addq = (s >= 13'd3329) ? s - 13'd3329 : s[11:0]; end endfunction
  reg [18:0] sa, sb, s2, ta, tb; reg [15:0] vd; reg [29:0] rd; reg [34:0] wd; reg [11:0] ac [0:NR-1]; integer i, b;
  wire [11:0] p, t; reg [11:0] pr, gr; (* use_dsp = "yes" *) reg [23:0] mm; reg [23:0] m2;
  reg vq; reg [1:0] rq; reg [4:0] wq; reg [95:0] xq;
  always @(posedge clk) begin vq <= v; rq <= row; wq <= w; xq <= x; end
  red3329 ra (.clk(clk), .c({6'd0, s2}), .r(p), .qt()); red3329 rb (.clk(clk), .c({1'b0, m2}), .r(t), .qt());
  always @(posedge clk) begin
    ta = 0; tb = 0;
    for (i=0;i<4;i=i+1) for (b=0;b<4;b=b+1) if (F[4*i+b]) ta = ta + ({7'd0, xq[12*i +: 12]} << b);
    for (i=4;i<8;i=i+1) for (b=0;b<4;b=b+1) if (F[4*i+b]) tb = tb + ({7'd0, xq[12*i +: 12]} << b);
    sa <= ta; sb <= tb; s2 <= sa + sb;
    vd <= {vd[14:0], vq}; rd <= {rd[27:0], rq}; wd <= {wd[29:0], wq};
    pr <= p; gr <= G[12*wd[34:30] +: 12]; mm <= pr * gr; m2 <= mm;
    if (clr) for (i=0;i<NR;i=i+1) ac[i] <= 12'd0;
    else if (vd[14]) ac[rd[29:28]] <= addq(ac[rd[29:28]], t);
  end
  genvar k; generate for (k=0;k<NR;k=k+1) begin: o assign acc[12*k +: 12] = ac[k]; end endgenerate
endmodule

// weighted sum of 8 lanes with an arbitrary weight per coefficient, accumulated mod q per row
module wsum_w #(parameter [3071:0] WI = 3072'h0) (
  input wire clk, clr, v, input wire [1:0] row, input wire [4:0] w, input wire [95:0] x, output wire [47:0] acc);
  function [11:0] addq(input [11:0] a, input [11:0] b); reg [12:0] s; begin s = {1'b0,a} + {1'b0,b}; addq = (s >= 13'd3329) ? s - 13'd3329 : s[11:0]; end endfunction
  (* rom_style = "block" *) reg [95:0] rom [0:31]; integer ri;
  initial for (ri=0;ri<32;ri=ri+1) rom[ri] = WI[96*ri +: 96];
  reg [95:0] xr, wr; reg [23:0] pm [0:7]; reg [23:0] pq [0:7]; reg [24:0] ps [0:3]; reg [13:0] su; wire [11:0] u [0:3]; wire [11:0] t;
  reg [15:0] vd; reg [29:0] rd; reg [11:0] ac [0:3]; integer i;
  genvar k;
  generate for (k=0;k<8;k=k+1) begin: m
    (* use_dsp = "yes" *) reg [23:0] pp; always @(posedge clk) pp <= xr[12*k +: 12] * wr[12*k +: 12];
    always @* pm[k] = pp;
  end endgenerate
  generate for (k=0;k<4;k=k+1) begin: r red3329 rr (.clk(clk), .c(ps[k]), .r(u[k]), .qt()); end endgenerate
  red3329 rt (.clk(clk), .c({11'd0, su}), .r(t), .qt());
  always @(posedge clk) begin
    xr <= x; wr <= rom[w];
    for (i=0;i<8;i=i+1) pq[i] <= pm[i];
    for (i=0;i<4;i=i+1) ps[i] <= {1'b0, pq[2*i]} + {1'b0, pq[2*i+1]};
    su <= {2'b0, u[0]} + {2'b0, u[1]} + {2'b0, u[2]} + {2'b0, u[3]};
    vd <= {vd[14:0], v}; rd <= {rd[27:0], row};
    if (clr) for (i=0;i<4;i=i+1) ac[i] <= 12'd0;
    else if (vd[14]) ac[rd[29:28]] <= addq(ac[rd[29:28]], t);
  end
  generate for (k=0;k<4;k=k+1) begin: o assign acc[12*k +: 12] = ac[k]; end endgenerate
endmodule

// checksum of 16 small noise coefficients per cycle (values -2..2), weights from two tables, per polynomial id
module nsum16 #(parameter [3071:0] WN = 3072'h0, parameter [3071:0] NI = 3072'h0) (
  input wire clk, clr, v, input wire [2:0] id, input wire [3:0] k, input wire [47:0] e, output wire [83:0] acc);
  function [11:0] addq(input [11:0] a, input [11:0] b); reg [12:0] s; begin s = {1'b0,a} + {1'b0,b}; addq = (s >= 13'd3329) ? s - 13'd3329 : s[11:0]; end endfunction
  function signed [15:0] term(input [2:0] ev, input [11:0] wv); case (ev)
      3'd1: term = {4'd0, wv}; 3'd2: term = {3'd0, wv, 1'b0}; 3'd7: term = -{4'd0, wv}; 3'd6: term = -{3'd0, wv, 1'b0}; default: term = 16'sd0; endcase endfunction
  (* rom_style = "block" *) reg [191:0] rom [0:31]; integer ri;
  initial for (ri=0;ri<16;ri=ri+1) begin rom[ri] = WN[192*ri +: 192]; rom[16+ri] = NI[192*ri +: 192]; end
  reg [191:0] wr; reg [47:0] er; reg signed [15:0] ps [0:3]; reg signed [15:0] tsum; reg [17:0] tot; wire [11:0] t;
  reg [8:0] vd; reg [26:0] idd; reg [11:0] ac [0:6]; integer i, n;
  red3329 rr (.clk(clk), .c({7'd0, tot}), .r(t), .qt());
  always @(posedge clk) begin
    wr <= rom[{(id >= 3'd3), k}]; er <= e;
    for (i=0;i<4;i=i+1) begin tsum = 16'sd0; for (n=4*i;n<4*i+4;n=n+1) tsum = tsum + term(er[3*n +: 3], wr[12*n +: 12]); ps[i] <= tsum; end
    tot <= $unsigned({{2{ps[0][15]}}, ps[0]} + {{2{ps[1][15]}}, ps[1]} + {{2{ps[2][15]}}, ps[2]} + {{2{ps[3][15]}}, ps[3]} + 18'sd106528);
    vd <= {vd[7:0], v}; idd <= {idd[23:0], id};
    if (clr) for (i=0;i<7;i=i+1) ac[i] <= 12'd0;
    else if (vd[7]) ac[idd[23:21]] <= addq(ac[idd[23:21]], t);
  end
  genvar g; generate for (g=0;g<7;g=g+1) begin: o assign acc[12*g +: 12] = ac[g]; end endgenerate
endmodule

// message contribution to the last row's checksum
module msum #(parameter [3071:0] MI = 3072'h0) (input wire clk, clr, v, input wire [4:0] w, input wire [7:0] m, output wire [11:0] acc);
  function [11:0] addq(input [11:0] a, input [11:0] b); reg [12:0] s; begin s = {1'b0,a} + {1'b0,b}; addq = (s >= 13'd3329) ? s - 13'd3329 : s[11:0]; end endfunction
  (* rom_style = "block" *) reg [95:0] rom [0:31]; integer ri;
  initial for (ri=0;ri<32;ri=ri+1) rom[ri] = MI[96*ri +: 96];
  reg [95:0] wr; reg [7:0] mr; reg [14:0] s, ts; wire [11:0] t; reg [7:0] vd; reg [11:0] ac; integer i;
  red3329 rr (.clk(clk), .c({10'd0, s}), .r(t), .qt());
  always @(posedge clk) begin
    wr <= rom[w]; mr <= m;
    ts = 15'd0; for (i=0;i<8;i=i+1) if (mr[i]) ts = ts + {3'd0, wr[12*i +: 12]}; s <= ts;
    vd <= {vd[6:0], v};
    if (clr) ac <= 12'd0; else if (vd[6]) ac <= addq(ac, t);
  end
  assign acc = ac;
endmodule

// second Keccak state for the duplicate check: same control inputs, its own data path and registers
module keccak_dup (
  input wire clk, rst, done, krun, kfull, hlast, hfirst, m_ok, bfull, sqfree, sdone,
  input wire [2:0] km, input wire [2:0] pn, input wire [1087:0] blk, input wire [255:0] mreg2, rho2,
  output reg [1599:0] st2, output reg [4:0] rnd2, output reg [2:0] pn2, output reg [1:0] xi2, xj2, output reg [255:0] rr2, kss2);
  localparam [2:0] KH=0, KG=1, KP=2, KX=3, KI=4;
  function [63:0] krc(input [4:0] r); case (r)
      5'd0: krc = 64'h0000000000000001;
      5'd1: krc = 64'h0000000000008082;
      5'd2: krc = 64'h800000000000808a;
      5'd3: krc = 64'h8000000080008000;
      5'd4: krc = 64'h000000000000808b;
      5'd5: krc = 64'h0000000080000001;
      5'd6: krc = 64'h8000000080008081;
      5'd7: krc = 64'h8000000000008009;
      5'd8: krc = 64'h000000000000008a;
      5'd9: krc = 64'h0000000000000088;
      5'd10: krc = 64'h0000000080008009;
      5'd11: krc = 64'h000000008000000a;
      5'd12: krc = 64'h000000008000808b;
      5'd13: krc = 64'h800000000000008b;
      5'd14: krc = 64'h8000000000008089;
      5'd15: krc = 64'h8000000000008003;
      5'd16: krc = 64'h8000000000008002;
      5'd17: krc = 64'h8000000000000080;
      5'd18: krc = 64'h000000000000800a;
      5'd19: krc = 64'h800000008000000a;
      5'd20: krc = 64'h8000000080008081;
      5'd21: krc = 64'h8000000000008080;
      5'd22: krc = 64'h0000000080000001;
      5'd23: krc = 64'h8000000080008008;
      default: krc = 64'd0; endcase endfunction
  function [1599:0] kround(input [1599:0] s, input [4:0] r);
    reg [63:0] a [0:24]; reg [63:0] d [0:24]; reg [63:0] b [0:24]; reg [63:0] c [0:4]; integer x, y;
    begin
      for (x=0;x<25;x=x+1) a[x] = s[64*x +: 64];
      for (x=0;x<5;x=x+1) c[x] = a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
      for (x=0;x<5;x=x+1) for (y=0;y<5;y=y+1) d[x+5*y] = a[x+5*y] ^ c[(x+4)%5] ^ {c[(x+1)%5][62:0], c[(x+1)%5][63]};
      b[0] = d[0];
      b[16] = {d[5][27:0], d[5][63:28]};
      b[7] = {d[10][60:0], d[10][63:61]};
      b[23] = {d[15][22:0], d[15][63:23]};
      b[14] = {d[20][45:0], d[20][63:46]};
      b[10] = {d[1][62:0], d[1][63:63]};
      b[1] = {d[6][19:0], d[6][63:20]};
      b[17] = {d[11][53:0], d[11][63:54]};
      b[8] = {d[16][18:0], d[16][63:19]};
      b[24] = {d[21][61:0], d[21][63:62]};
      b[20] = {d[2][1:0], d[2][63:2]};
      b[11] = {d[7][57:0], d[7][63:58]};
      b[2] = {d[12][20:0], d[12][63:21]};
      b[18] = {d[17][48:0], d[17][63:49]};
      b[9] = {d[22][2:0], d[22][63:3]};
      b[5] = {d[3][35:0], d[3][63:36]};
      b[21] = {d[8][8:0], d[8][63:9]};
      b[12] = {d[13][38:0], d[13][63:39]};
      b[3] = {d[18][42:0], d[18][63:43]};
      b[19] = {d[23][7:0], d[23][63:8]};
      b[15] = {d[4][36:0], d[4][63:37]};
      b[6] = {d[9][43:0], d[9][63:44]};
      b[22] = {d[14][24:0], d[14][63:25]};
      b[13] = {d[19][55:0], d[19][63:56]};
      b[4] = {d[24][49:0], d[24][63:50]};
      for (y=0;y<5;y=y+1) for (x=0;x<5;x=x+1) kround[64*(x+5*y) +: 64] = b[x+5*y] ^ (~b[(x+1)%5+5*y] & b[(x+2)%5+5*y]);
      kround[63:0] = kround[63:0] ^ krc(r);
    end
  endfunction
  function [1599:0] f_prf(input [255:0] r, input [2:0] n); begin
    f_prf = 1600'd0; f_prf[255:0] = r; f_prf[271:256] = {8'h1f, 5'd0, n}; f_prf[1087] = 1'b1; end endfunction
  function [1599:0] f_xof(input [255:0] r, input [1:0] i, input [1:0] j); begin
    f_xof = 1600'd0; f_xof[255:0] = r; f_xof[279:256] = {8'h1f, 6'd0, j, 6'd0, i}; f_xof[1343] = 1'b1; end endfunction
  always @(posedge clk) begin
    if (krun) begin st2 <= kround(st2, rnd2); rnd2 <= rnd2 + 5'd1; end
    else case (km)
      KH: if (kfull & hlast) begin
            if (m_ok) begin st2 <= 1600'd0; st2[511:0] <= {st2[255:0], mreg2}; st2[519:512] <= 8'h06; st2[575] <= 1'b1; rnd2 <= 0; end
          end else if (bfull) begin st2 <= (hfirst ? 1600'd0 : st2) ^ {512'd0, blk}; rnd2 <= 0; end
      KG: if (kfull) begin kss2 <= st2[255:0]; rr2 <= st2[511:256]; st2 <= f_prf(st2[511:256], 3'd0); pn2 <= 0; rnd2 <= 0; end
      KP: if (kfull & sqfree) begin
            rnd2 <= 0; pn2 <= pn2 + 3'd1;
            if (pn2 == 3'd6) begin xi2 <= 0; xj2 <= 0; st2 <= f_xof(rho2, 2'd0, 2'd0); end else st2 <= f_prf(rr2, pn2 + 3'd1);
          end
      KX: if (kfull & sqfree & ~sdone) rnd2 <= 0;
      default: ;
    endcase
    if (km == KX && sdone) begin
      rnd2 <= 0;
      if (!(xj2 == 2'd2 && xi2 == 2'd2)) begin xj2 <= (xj2 == 2'd2) ? 2'd0 : xj2 + 2'd1; xi2 <= (xj2 == 2'd2) ? xi2 + 2'd1 : xi2;
        st2 <= (xj2 == 2'd2) ? f_xof(rho2, xi2 + 2'd1, 2'd0) : f_xof(rho2, xi2, xj2 + 2'd1); end
    end
    if (rst | done) rnd2 <= 0;
    if (rst) st2 <= 1600'd0;
  end
endmodule
`default_nettype wire
