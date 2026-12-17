;=============================================================================
; Dexter/src/disasm/vex3_tbl.inc
; Tabela VEX3 (C4, mapas 0F/0F38/0F3A): mnemonico + forma de operando.
;
; GERADO por tools/gen_vex3.py (capstone 5.0.7 + NASM como juiz).
; NAO EDITAR A MAO. Regenerar: python tools\gen_vex3.py
;
; Descritor (20 B, alinhado a 4):
;   dq mnemonico (ou ponteiro p/ tabela de grupo se bit5)
;   db nops | flags (0x80 vvvv=0; 0x40 sem forma; 0x20 grupo;
;                    0x08 ModRM; 0x10 imm8)
;   db role0, class0, role1, class1
;   db role2, class2, role3, class3
;   db 0,0,0
; Indice: vex3_idx[(((mm-1)*4+pp)*2+W)*2+L)*256+op] = id (0xFFFF=db).
; Grupo: id aponta p/ descritor com bit5; dq = vex3_grp_<g> (8 dq);
;        escolha em ((ModRM>>3)&7). 0 = db/legado.
;=============================================================================

%define VEX3_DESC_NONE 0xFFFF
%define VEX3_DESC_SIZE 20
%define VEX3_F_GROUP 0x20

section .rodata

s_v3_0000: db "vmovups", 0
s_v3_0001: db "vmovups", 0
s_v3_0002: db "vmovhlps", 0
s_v3_0003: db "vmovlps", 0
s_v3_0004: db "vunpcklps", 0
s_v3_0005: db "vunpckhps", 0
s_v3_0006: db "vmovlhps", 0
s_v3_0007: db "vmovhps", 0
s_v3_0008: db "vmovaps", 0
s_v3_0009: db "vmovaps", 0
s_v3_0010: db "vmovntps", 0
s_v3_0011: db "vucomiss", 0
s_v3_0012: db "vcomiss", 0
s_v3_0013: db "knotw", 0
s_v3_0014: db "vmovmskps", 0
s_v3_0015: db "vsqrtps", 0
s_v3_0016: db "vrsqrtps", 0
s_v3_0017: db "vrcpps", 0
s_v3_0018: db "vandps", 0
s_v3_0019: db "vandnps", 0
s_v3_0020: db "vorps", 0
s_v3_0021: db "vxorps", 0
s_v3_0022: db "vaddps", 0
s_v3_0023: db "vmulps", 0
s_v3_0024: db "vcvtps2pd", 0
s_v3_0025: db "vcvtdq2ps", 0
s_v3_0026: db "vsubps", 0
s_v3_0027: db "vminps", 0
s_v3_0028: db "vdivps", 0
s_v3_0029: db "vmaxps", 0
s_v3_0030: db "vzeroupper", 0
s_v3_0031: db "kmovw", 0
s_v3_0032: db "kmovw", 0
s_v3_0033: db "kmovw", 0
s_v3_0034: db "kmovw", 0
s_v3_0035: db "kortestw", 0
s_v3_0036: db "ktestw", 0
s_v3_0037: db "vcmpfalse_osps", 0
s_v3_0038: db "vshufps", 0
s_v3_0039: db "vmovups", 0
s_v3_0040: db "vmovups", 0
s_v3_0041: db "vunpcklps", 0
s_v3_0042: db "vunpckhps", 0
s_v3_0043: db "vmovaps", 0
s_v3_0044: db "vmovaps", 0
s_v3_0045: db "vmovntps", 0
s_v3_0046: db "vucomiss", 0
s_v3_0047: db "vcomiss", 0
s_v3_0048: db "kandw", 0
s_v3_0049: db "kandnw", 0
s_v3_0050: db "korw", 0
s_v3_0051: db "kxnorw", 0
s_v3_0052: db "kxorw", 0
s_v3_0053: db "kaddw", 0
s_v3_0054: db "kunpckwd", 0
s_v3_0055: db "vmovmskps", 0
s_v3_0056: db "vsqrtps", 0
s_v3_0057: db "vrsqrtps", 0
s_v3_0058: db "vrcpps", 0
s_v3_0059: db "vandps", 0
s_v3_0060: db "vandnps", 0
s_v3_0061: db "vorps", 0
s_v3_0062: db "vxorps", 0
s_v3_0063: db "vaddps", 0
s_v3_0064: db "vmulps", 0
s_v3_0065: db "vcvtps2pd", 0
s_v3_0066: db "vcvtdq2ps", 0
s_v3_0067: db "vsubps", 0
s_v3_0068: db "vminps", 0
s_v3_0069: db "vdivps", 0
s_v3_0070: db "vmaxps", 0
s_v3_0071: db "vzeroall", 0
s_v3_0072: db "vcmpfalse_osps", 0
s_v3_0073: db "vshufps", 0
s_v3_0074: db "vmovups", 0
s_v3_0075: db "vmovups", 0
s_v3_0076: db "vmovhlps", 0
s_v3_0077: db "vmovlps", 0
s_v3_0078: db "vunpcklps", 0
s_v3_0079: db "vunpckhps", 0
s_v3_0080: db "vmovlhps", 0
s_v3_0081: db "vmovhps", 0
s_v3_0082: db "vmovaps", 0
s_v3_0083: db "vmovaps", 0
s_v3_0084: db "vmovntps", 0
s_v3_0085: db "vucomiss", 0
s_v3_0086: db "vcomiss", 0
s_v3_0087: db "knotq", 0
s_v3_0088: db "vmovmskps", 0
s_v3_0089: db "vsqrtps", 0
s_v3_0090: db "vrsqrtps", 0
s_v3_0091: db "vrcpps", 0
s_v3_0092: db "vandps", 0
s_v3_0093: db "vandnps", 0
s_v3_0094: db "vorps", 0
s_v3_0095: db "vxorps", 0
s_v3_0096: db "vaddps", 0
s_v3_0097: db "vmulps", 0
s_v3_0098: db "vcvtps2pd", 0
s_v3_0099: db "vcvtdq2ps", 0
s_v3_0100: db "vsubps", 0
s_v3_0101: db "vminps", 0
s_v3_0102: db "vdivps", 0
s_v3_0103: db "vmaxps", 0
s_v3_0104: db "vzeroupper", 0
s_v3_0105: db "kmovq", 0
s_v3_0106: db "kmovq", 0
s_v3_0107: db "kortestq", 0
s_v3_0108: db "ktestq", 0
s_v3_0109: db "vcmpfalse_osps", 0
s_v3_0110: db "vshufps", 0
s_v3_0111: db "vmovups", 0
s_v3_0112: db "vmovups", 0
s_v3_0113: db "vunpcklps", 0
s_v3_0114: db "vunpckhps", 0
s_v3_0115: db "vmovaps", 0
s_v3_0116: db "vmovaps", 0
s_v3_0117: db "vmovntps", 0
s_v3_0118: db "vucomiss", 0
s_v3_0119: db "vcomiss", 0
s_v3_0120: db "kandq", 0
s_v3_0121: db "kandnq", 0
s_v3_0122: db "korq", 0
s_v3_0123: db "kxnorq", 0
s_v3_0124: db "kxorq", 0
s_v3_0125: db "kaddq", 0
s_v3_0126: db "kunpckdq", 0
s_v3_0127: db "vmovmskps", 0
s_v3_0128: db "vsqrtps", 0
s_v3_0129: db "vrsqrtps", 0
s_v3_0130: db "vrcpps", 0
s_v3_0131: db "vandps", 0
s_v3_0132: db "vandnps", 0
s_v3_0133: db "vorps", 0
s_v3_0134: db "vxorps", 0
s_v3_0135: db "vaddps", 0
s_v3_0136: db "vmulps", 0
s_v3_0137: db "vcvtps2pd", 0
s_v3_0138: db "vcvtdq2ps", 0
s_v3_0139: db "vsubps", 0
s_v3_0140: db "vminps", 0
s_v3_0141: db "vdivps", 0
s_v3_0142: db "vmaxps", 0
s_v3_0143: db "vzeroall", 0
s_v3_0144: db "vcmpfalse_osps", 0
s_v3_0145: db "vshufps", 0
s_v3_0146: db "vmovupd", 0
s_v3_0147: db "vmovupd", 0
s_v3_0148: db "vmovlpd", 0
s_v3_0149: db "vmovlpd", 0
s_v3_0150: db "vunpcklpd", 0
s_v3_0151: db "vunpckhpd", 0
s_v3_0152: db "vmovhpd", 0
s_v3_0153: db "vmovhpd", 0
s_v3_0154: db "vmovapd", 0
s_v3_0155: db "vmovapd", 0
s_v3_0156: db "vmovntpd", 0
s_v3_0157: db "vucomisd", 0
s_v3_0158: db "vcomisd", 0
s_v3_0159: db "knotb", 0
s_v3_0160: db "vmovmskpd", 0
s_v3_0161: db "vsqrtpd", 0
s_v3_0162: db "vandpd", 0
s_v3_0163: db "vandnpd", 0
s_v3_0164: db "vorpd", 0
s_v3_0165: db "vxorpd", 0
s_v3_0166: db "vaddpd", 0
s_v3_0167: db "vmulpd", 0
s_v3_0168: db "vcvtpd2ps", 0
s_v3_0169: db "vcvtps2dq", 0
s_v3_0170: db "vsubpd", 0
s_v3_0171: db "vminpd", 0
s_v3_0172: db "vdivpd", 0
s_v3_0173: db "vmaxpd", 0
s_v3_0174: db "vpunpcklbw", 0
s_v3_0175: db "vpunpcklwd", 0
s_v3_0176: db "vpunpckldq", 0
s_v3_0177: db "vpacksswb", 0
s_v3_0178: db "vpcmpgtb", 0
s_v3_0179: db "vpcmpgtw", 0
s_v3_0180: db "vpcmpgtd", 0
s_v3_0181: db "vpackuswb", 0
s_v3_0182: db "vpunpckhbw", 0
s_v3_0183: db "vpunpckhwd", 0
s_v3_0184: db "vpunpckhdq", 0
s_v3_0185: db "vpackssdw", 0
s_v3_0186: db "vpunpcklqdq", 0
s_v3_0187: db "vpunpckhqdq", 0
s_v3_0188: db "vmovd", 0
s_v3_0189: db "vmovdqa", 0
s_v3_0190: db "vpshufd", 0
s_v3_0191: db "vpcmpeqb", 0
s_v3_0192: db "vpcmpeqw", 0
s_v3_0193: db "vpcmpeqd", 0
s_v3_0194: db "vhaddpd", 0
s_v3_0195: db "vhsubpd", 0
s_v3_0196: db "vmovd", 0
s_v3_0197: db "vmovdqa", 0
s_v3_0198: db "kmovb", 0
s_v3_0199: db "kmovb", 0
s_v3_0200: db "kmovb", 0
s_v3_0201: db "kmovb", 0
s_v3_0202: db "kortestb", 0
s_v3_0203: db "ktestb", 0
s_v3_0204: db "vcmpfalse_ospd", 0
s_v3_0205: db "vpinsrw", 0
s_v3_0206: db "vpextrw", 0
s_v3_0207: db "vshufpd", 0
s_v3_0208: db "vaddsubpd", 0
s_v3_0209: db "vpsrlw", 0
s_v3_0210: db "vpsrld", 0
s_v3_0211: db "vpsrlq", 0
s_v3_0212: db "vpaddq", 0
s_v3_0213: db "vpmullw", 0
s_v3_0214: db "vmovq", 0
s_v3_0215: db "vpmovmskb", 0
s_v3_0216: db "vpsubusb", 0
s_v3_0217: db "vpsubusw", 0
s_v3_0218: db "vpminub", 0
s_v3_0219: db "vpand", 0
s_v3_0220: db "vpaddusb", 0
s_v3_0221: db "vpaddusw", 0
s_v3_0222: db "vpmaxub", 0
s_v3_0223: db "vpandn", 0
s_v3_0224: db "vpavgb", 0
s_v3_0225: db "vpsraw", 0
s_v3_0226: db "vpsrad", 0
s_v3_0227: db "vpavgw", 0
s_v3_0228: db "vpmulhuw", 0
s_v3_0229: db "vpmulhw", 0
s_v3_0230: db "vcvttpd2dq", 0
s_v3_0231: db "vmovntdq", 0
s_v3_0232: db "vpsubsb", 0
s_v3_0233: db "vpsubsw", 0
s_v3_0234: db "vpminsw", 0
s_v3_0235: db "vpor", 0
s_v3_0236: db "vpaddsb", 0
s_v3_0237: db "vpaddsw", 0
s_v3_0238: db "vpmaxsw", 0
s_v3_0239: db "vpxor", 0
s_v3_0240: db "vpsllw", 0
s_v3_0241: db "vpslld", 0
s_v3_0242: db "vpsllq", 0
s_v3_0243: db "vpmuludq", 0
s_v3_0244: db "vpmaddwd", 0
s_v3_0245: db "vpsadbw", 0
s_v3_0246: db "vmaskmovdqu", 0
s_v3_0247: db "vpsubb", 0
s_v3_0248: db "vpsubw", 0
s_v3_0249: db "vpsubd", 0
s_v3_0250: db "vpsubq", 0
s_v3_0251: db "vpaddb", 0
s_v3_0252: db "vpaddw", 0
s_v3_0253: db "vpaddd", 0
s_v3_0254: db "vmovupd", 0
s_v3_0255: db "vmovupd", 0
s_v3_0256: db "vunpcklpd", 0
s_v3_0257: db "vunpckhpd", 0
s_v3_0258: db "vmovapd", 0
s_v3_0259: db "vmovapd", 0
s_v3_0260: db "vmovntpd", 0
s_v3_0261: db "vucomisd", 0
s_v3_0262: db "vcomisd", 0
s_v3_0263: db "kandb", 0
s_v3_0264: db "kandnb", 0
s_v3_0265: db "korb", 0
s_v3_0266: db "kxnorb", 0
s_v3_0267: db "kxorb", 0
s_v3_0268: db "kaddb", 0
s_v3_0269: db "kunpckbw", 0
s_v3_0270: db "vmovmskpd", 0
s_v3_0271: db "vsqrtpd", 0
s_v3_0272: db "vandpd", 0
s_v3_0273: db "vandnpd", 0
s_v3_0274: db "vorpd", 0
s_v3_0275: db "vxorpd", 0
s_v3_0276: db "vaddpd", 0
s_v3_0277: db "vmulpd", 0
s_v3_0278: db "vcvtpd2ps", 0
s_v3_0279: db "vcvtps2dq", 0
s_v3_0280: db "vsubpd", 0
s_v3_0281: db "vminpd", 0
s_v3_0282: db "vdivpd", 0
s_v3_0283: db "vmaxpd", 0
s_v3_0284: db "vpunpcklbw", 0
s_v3_0285: db "vpunpcklwd", 0
s_v3_0286: db "vpunpckldq", 0
s_v3_0287: db "vpacksswb", 0
s_v3_0288: db "vpcmpgtb", 0
s_v3_0289: db "vpcmpgtw", 0
s_v3_0290: db "vpcmpgtd", 0
s_v3_0291: db "vpackuswb", 0
s_v3_0292: db "vpunpckhbw", 0
s_v3_0293: db "vpunpckhwd", 0
s_v3_0294: db "vpunpckhdq", 0
s_v3_0295: db "vpackssdw", 0
s_v3_0296: db "vpunpcklqdq", 0
s_v3_0297: db "vpunpckhqdq", 0
s_v3_0298: db "vmovdqa", 0
s_v3_0299: db "vpshufd", 0
s_v3_0300: db "vpcmpeqb", 0
s_v3_0301: db "vpcmpeqw", 0
s_v3_0302: db "vpcmpeqd", 0
s_v3_0303: db "vhaddpd", 0
s_v3_0304: db "vhsubpd", 0
s_v3_0305: db "vmovdqa", 0
s_v3_0306: db "vcmpfalse_ospd", 0
s_v3_0307: db "vshufpd", 0
s_v3_0308: db "vaddsubpd", 0
s_v3_0309: db "vpsrlw", 0
s_v3_0310: db "vpsrld", 0
s_v3_0311: db "vpsrlq", 0
s_v3_0312: db "vpaddq", 0
s_v3_0313: db "vpmullw", 0
s_v3_0314: db "vpmovmskb", 0
s_v3_0315: db "vpsubusb", 0
s_v3_0316: db "vpsubusw", 0
s_v3_0317: db "vpminub", 0
s_v3_0318: db "vpand", 0
s_v3_0319: db "vpaddusb", 0
s_v3_0320: db "vpaddusw", 0
s_v3_0321: db "vpmaxub", 0
s_v3_0322: db "vpandn", 0
s_v3_0323: db "vpavgb", 0
s_v3_0324: db "vpsraw", 0
s_v3_0325: db "vpsrad", 0
s_v3_0326: db "vpavgw", 0
s_v3_0327: db "vpmulhuw", 0
s_v3_0328: db "vpmulhw", 0
s_v3_0329: db "vcvttpd2dq", 0
s_v3_0330: db "vmovntdq", 0
s_v3_0331: db "vpsubsb", 0
s_v3_0332: db "vpsubsw", 0
s_v3_0333: db "vpminsw", 0
s_v3_0334: db "vpor", 0
s_v3_0335: db "vpaddsb", 0
s_v3_0336: db "vpaddsw", 0
s_v3_0337: db "vpmaxsw", 0
s_v3_0338: db "vpxor", 0
s_v3_0339: db "vpsllw", 0
s_v3_0340: db "vpslld", 0
s_v3_0341: db "vpsllq", 0
s_v3_0342: db "vpmuludq", 0
s_v3_0343: db "vpmaddwd", 0
s_v3_0344: db "vpsadbw", 0
s_v3_0345: db "vpsubb", 0
s_v3_0346: db "vpsubw", 0
s_v3_0347: db "vpsubd", 0
s_v3_0348: db "vpsubq", 0
s_v3_0349: db "vpaddb", 0
s_v3_0350: db "vpaddw", 0
s_v3_0351: db "vpaddd", 0
s_v3_0352: db "vmovupd", 0
s_v3_0353: db "vmovupd", 0
s_v3_0354: db "vmovlpd", 0
s_v3_0355: db "vmovlpd", 0
s_v3_0356: db "vunpcklpd", 0
s_v3_0357: db "vunpckhpd", 0
s_v3_0358: db "vmovhpd", 0
s_v3_0359: db "vmovhpd", 0
s_v3_0360: db "vmovapd", 0
s_v3_0361: db "vmovapd", 0
s_v3_0362: db "vmovntpd", 0
s_v3_0363: db "vucomisd", 0
s_v3_0364: db "vcomisd", 0
s_v3_0365: db "knotd", 0
s_v3_0366: db "vmovmskpd", 0
s_v3_0367: db "vsqrtpd", 0
s_v3_0368: db "vandpd", 0
s_v3_0369: db "vandnpd", 0
s_v3_0370: db "vorpd", 0
s_v3_0371: db "vxorpd", 0
s_v3_0372: db "vaddpd", 0
s_v3_0373: db "vmulpd", 0
s_v3_0374: db "vcvtpd2ps", 0
s_v3_0375: db "vcvtps2dq", 0
s_v3_0376: db "vsubpd", 0
s_v3_0377: db "vminpd", 0
s_v3_0378: db "vdivpd", 0
s_v3_0379: db "vmaxpd", 0
s_v3_0380: db "vpunpcklbw", 0
s_v3_0381: db "vpunpcklwd", 0
s_v3_0382: db "vpunpckldq", 0
s_v3_0383: db "vpacksswb", 0
s_v3_0384: db "vpcmpgtb", 0
s_v3_0385: db "vpcmpgtw", 0
s_v3_0386: db "vpcmpgtd", 0
s_v3_0387: db "vpackuswb", 0
s_v3_0388: db "vpunpckhbw", 0
s_v3_0389: db "vpunpckhwd", 0
s_v3_0390: db "vpunpckhdq", 0
s_v3_0391: db "vpackssdw", 0
s_v3_0392: db "vpunpcklqdq", 0
s_v3_0393: db "vpunpckhqdq", 0
s_v3_0394: db "vmovq", 0
s_v3_0395: db "vmovdqa", 0
s_v3_0396: db "vpshufd", 0
s_v3_0397: db "vpcmpeqb", 0
s_v3_0398: db "vpcmpeqw", 0
s_v3_0399: db "vpcmpeqd", 0
s_v3_0400: db "vhaddpd", 0
s_v3_0401: db "vhsubpd", 0
s_v3_0402: db "vmovq", 0
s_v3_0403: db "vmovdqa", 0
s_v3_0404: db "kmovd", 0
s_v3_0405: db "kmovd", 0
s_v3_0406: db "kortestd", 0
s_v3_0407: db "ktestd", 0
s_v3_0408: db "vcmpfalse_ospd", 0
s_v3_0409: db "vshufpd", 0
s_v3_0410: db "vaddsubpd", 0
s_v3_0411: db "vpsrlw", 0
s_v3_0412: db "vpsrld", 0
s_v3_0413: db "vpsrlq", 0
s_v3_0414: db "vpaddq", 0
s_v3_0415: db "vpmullw", 0
s_v3_0416: db "vmovq", 0
s_v3_0417: db "vpmovmskb", 0
s_v3_0418: db "vpsubusb", 0
s_v3_0419: db "vpsubusw", 0
s_v3_0420: db "vpminub", 0
s_v3_0421: db "vpand", 0
s_v3_0422: db "vpaddusb", 0
s_v3_0423: db "vpaddusw", 0
s_v3_0424: db "vpmaxub", 0
s_v3_0425: db "vpandn", 0
s_v3_0426: db "vpavgb", 0
s_v3_0427: db "vpsraw", 0
s_v3_0428: db "vpsrad", 0
s_v3_0429: db "vpavgw", 0
s_v3_0430: db "vpmulhuw", 0
s_v3_0431: db "vpmulhw", 0
s_v3_0432: db "vcvttpd2dq", 0
s_v3_0433: db "vmovntdq", 0
s_v3_0434: db "vpsubsb", 0
s_v3_0435: db "vpsubsw", 0
s_v3_0436: db "vpminsw", 0
s_v3_0437: db "vpor", 0
s_v3_0438: db "vpaddsb", 0
s_v3_0439: db "vpaddsw", 0
s_v3_0440: db "vpmaxsw", 0
s_v3_0441: db "vpxor", 0
s_v3_0442: db "vpsllw", 0
s_v3_0443: db "vpslld", 0
s_v3_0444: db "vpsllq", 0
s_v3_0445: db "vpmuludq", 0
s_v3_0446: db "vpmaddwd", 0
s_v3_0447: db "vpsadbw", 0
s_v3_0448: db "vmaskmovdqu", 0
s_v3_0449: db "vpsubb", 0
s_v3_0450: db "vpsubw", 0
s_v3_0451: db "vpsubd", 0
s_v3_0452: db "vpsubq", 0
s_v3_0453: db "vpaddb", 0
s_v3_0454: db "vpaddw", 0
s_v3_0455: db "vpaddd", 0
s_v3_0456: db "vmovupd", 0
s_v3_0457: db "vmovupd", 0
s_v3_0458: db "vunpcklpd", 0
s_v3_0459: db "vunpckhpd", 0
s_v3_0460: db "vmovapd", 0
s_v3_0461: db "vmovapd", 0
s_v3_0462: db "vmovntpd", 0
s_v3_0463: db "vucomisd", 0
s_v3_0464: db "vcomisd", 0
s_v3_0465: db "kandd", 0
s_v3_0466: db "kandnd", 0
s_v3_0467: db "kord", 0
s_v3_0468: db "kxnord", 0
s_v3_0469: db "kxord", 0
s_v3_0470: db "kaddd", 0
s_v3_0471: db "vmovmskpd", 0
s_v3_0472: db "vsqrtpd", 0
s_v3_0473: db "vandpd", 0
s_v3_0474: db "vandnpd", 0
s_v3_0475: db "vorpd", 0
s_v3_0476: db "vxorpd", 0
s_v3_0477: db "vaddpd", 0
s_v3_0478: db "vmulpd", 0
s_v3_0479: db "vcvtpd2ps", 0
s_v3_0480: db "vcvtps2dq", 0
s_v3_0481: db "vsubpd", 0
s_v3_0482: db "vminpd", 0
s_v3_0483: db "vdivpd", 0
s_v3_0484: db "vmaxpd", 0
s_v3_0485: db "vpunpcklbw", 0
s_v3_0486: db "vpunpcklwd", 0
s_v3_0487: db "vpunpckldq", 0
s_v3_0488: db "vpacksswb", 0
s_v3_0489: db "vpcmpgtb", 0
s_v3_0490: db "vpcmpgtw", 0
s_v3_0491: db "vpcmpgtd", 0
s_v3_0492: db "vpackuswb", 0
s_v3_0493: db "vpunpckhbw", 0
s_v3_0494: db "vpunpckhwd", 0
s_v3_0495: db "vpunpckhdq", 0
s_v3_0496: db "vpackssdw", 0
s_v3_0497: db "vpunpcklqdq", 0
s_v3_0498: db "vpunpckhqdq", 0
s_v3_0499: db "vmovdqa", 0
s_v3_0500: db "vpshufd", 0
s_v3_0501: db "vpcmpeqb", 0
s_v3_0502: db "vpcmpeqw", 0
s_v3_0503: db "vpcmpeqd", 0
s_v3_0504: db "vhaddpd", 0
s_v3_0505: db "vhsubpd", 0
s_v3_0506: db "vmovdqa", 0
s_v3_0507: db "vcmpfalse_ospd", 0
s_v3_0508: db "vshufpd", 0
s_v3_0509: db "vaddsubpd", 0
s_v3_0510: db "vpsrlw", 0
s_v3_0511: db "vpsrld", 0
s_v3_0512: db "vpsrlq", 0
s_v3_0513: db "vpaddq", 0
s_v3_0514: db "vpmullw", 0
s_v3_0515: db "vpmovmskb", 0
s_v3_0516: db "vpsubusb", 0
s_v3_0517: db "vpsubusw", 0
s_v3_0518: db "vpminub", 0
s_v3_0519: db "vpand", 0
s_v3_0520: db "vpaddusb", 0
s_v3_0521: db "vpaddusw", 0
s_v3_0522: db "vpmaxub", 0
s_v3_0523: db "vpandn", 0
s_v3_0524: db "vpavgb", 0
s_v3_0525: db "vpsraw", 0
s_v3_0526: db "vpsrad", 0
s_v3_0527: db "vpavgw", 0
s_v3_0528: db "vpmulhuw", 0
s_v3_0529: db "vpmulhw", 0
s_v3_0530: db "vcvttpd2dq", 0
s_v3_0531: db "vmovntdq", 0
s_v3_0532: db "vpsubsb", 0
s_v3_0533: db "vpsubsw", 0
s_v3_0534: db "vpminsw", 0
s_v3_0535: db "vpor", 0
s_v3_0536: db "vpaddsb", 0
s_v3_0537: db "vpaddsw", 0
s_v3_0538: db "vpmaxsw", 0
s_v3_0539: db "vpxor", 0
s_v3_0540: db "vpsllw", 0
s_v3_0541: db "vpslld", 0
s_v3_0542: db "vpsllq", 0
s_v3_0543: db "vpmuludq", 0
s_v3_0544: db "vpmaddwd", 0
s_v3_0545: db "vpsadbw", 0
s_v3_0546: db "vpsubb", 0
s_v3_0547: db "vpsubw", 0
s_v3_0548: db "vpsubd", 0
s_v3_0549: db "vpsubq", 0
s_v3_0550: db "vpaddb", 0
s_v3_0551: db "vpaddw", 0
s_v3_0552: db "vpaddd", 0
s_v3_0553: db "vmovss", 0
s_v3_0554: db "vmovss", 0
s_v3_0555: db "vmovsldup", 0
s_v3_0556: db "vmovshdup", 0
s_v3_0557: db "vcvtsi2ss", 0
s_v3_0558: db "vcvttss2si", 0
s_v3_0559: db "vcvtss2si", 0
s_v3_0560: db "vsqrtss", 0
s_v3_0561: db "vrsqrtss", 0
s_v3_0562: db "vrcpss", 0
s_v3_0563: db "vaddss", 0
s_v3_0564: db "vmulss", 0
s_v3_0565: db "vcvtss2sd", 0
s_v3_0566: db "vcvttps2dq", 0
s_v3_0567: db "vsubss", 0
s_v3_0568: db "vminss", 0
s_v3_0569: db "vdivss", 0
s_v3_0570: db "vmaxss", 0
s_v3_0571: db "vmovdqu", 0
s_v3_0572: db "vpshufhw", 0
s_v3_0573: db "vmovq", 0
s_v3_0574: db "vmovdqu", 0
s_v3_0575: db "vcmpfalse_osss", 0
s_v3_0576: db "vcvtdq2pd", 0
s_v3_0577: db "vmovss", 0
s_v3_0578: db "vmovss", 0
s_v3_0579: db "vmovsldup", 0
s_v3_0580: db "vmovshdup", 0
s_v3_0581: db "vcvtsi2ss", 0
s_v3_0582: db "vcvttss2si", 0
s_v3_0583: db "vcvtss2si", 0
s_v3_0584: db "vsqrtss", 0
s_v3_0585: db "vrsqrtss", 0
s_v3_0586: db "vrcpss", 0
s_v3_0587: db "vaddss", 0
s_v3_0588: db "vmulss", 0
s_v3_0589: db "vcvtss2sd", 0
s_v3_0590: db "vcvttps2dq", 0
s_v3_0591: db "vsubss", 0
s_v3_0592: db "vminss", 0
s_v3_0593: db "vdivss", 0
s_v3_0594: db "vmaxss", 0
s_v3_0595: db "vmovdqu", 0
s_v3_0596: db "vpshufhw", 0
s_v3_0597: db "vmovdqu", 0
s_v3_0598: db "vcmpfalse_osss", 0
s_v3_0599: db "vcvtdq2pd", 0
s_v3_0600: db "vmovss", 0
s_v3_0601: db "vmovss", 0
s_v3_0602: db "vmovsldup", 0
s_v3_0603: db "vmovshdup", 0
s_v3_0604: db "vcvtsi2ss", 0
s_v3_0605: db "vcvttss2si", 0
s_v3_0606: db "vcvtss2si", 0
s_v3_0607: db "vsqrtss", 0
s_v3_0608: db "vrsqrtss", 0
s_v3_0609: db "vrcpss", 0
s_v3_0610: db "vaddss", 0
s_v3_0611: db "vmulss", 0
s_v3_0612: db "vcvtss2sd", 0
s_v3_0613: db "vcvttps2dq", 0
s_v3_0614: db "vsubss", 0
s_v3_0615: db "vminss", 0
s_v3_0616: db "vdivss", 0
s_v3_0617: db "vmaxss", 0
s_v3_0618: db "vmovdqu", 0
s_v3_0619: db "vpshufhw", 0
s_v3_0620: db "vmovq", 0
s_v3_0621: db "vmovdqu", 0
s_v3_0622: db "vcmpfalse_osss", 0
s_v3_0623: db "vcvtdq2pd", 0
s_v3_0624: db "vmovss", 0
s_v3_0625: db "vmovss", 0
s_v3_0626: db "vmovsldup", 0
s_v3_0627: db "vmovshdup", 0
s_v3_0628: db "vcvtsi2ss", 0
s_v3_0629: db "vcvttss2si", 0
s_v3_0630: db "vcvtss2si", 0
s_v3_0631: db "vsqrtss", 0
s_v3_0632: db "vrsqrtss", 0
s_v3_0633: db "vrcpss", 0
s_v3_0634: db "vaddss", 0
s_v3_0635: db "vmulss", 0
s_v3_0636: db "vcvtss2sd", 0
s_v3_0637: db "vcvttps2dq", 0
s_v3_0638: db "vsubss", 0
s_v3_0639: db "vminss", 0
s_v3_0640: db "vdivss", 0
s_v3_0641: db "vmaxss", 0
s_v3_0642: db "vmovdqu", 0
s_v3_0643: db "vpshufhw", 0
s_v3_0644: db "vmovdqu", 0
s_v3_0645: db "vcmpfalse_osss", 0
s_v3_0646: db "vcvtdq2pd", 0
s_v3_0647: db "vmovsd", 0
s_v3_0648: db "vmovsd", 0
s_v3_0649: db "vmovddup", 0
s_v3_0650: db "vcvtsi2sd", 0
s_v3_0651: db "vcvttsd2si", 0
s_v3_0652: db "vcvtsd2si", 0
s_v3_0653: db "vsqrtsd", 0
s_v3_0654: db "vaddsd", 0
s_v3_0655: db "vmulsd", 0
s_v3_0656: db "vcvtsd2ss", 0
s_v3_0657: db "vsubsd", 0
s_v3_0658: db "vminsd", 0
s_v3_0659: db "vdivsd", 0
s_v3_0660: db "vmaxsd", 0
s_v3_0661: db "vpshuflw", 0
s_v3_0662: db "vhaddps", 0
s_v3_0663: db "vhsubps", 0
s_v3_0664: db "kmovd", 0
s_v3_0665: db "kmovd", 0
s_v3_0666: db "vcmpfalse_ossd", 0
s_v3_0667: db "vaddsubps", 0
s_v3_0668: db "vcvtpd2dq", 0
s_v3_0669: db "vlddqu", 0
s_v3_0670: db "vmovsd", 0
s_v3_0671: db "vmovsd", 0
s_v3_0672: db "vmovddup", 0
s_v3_0673: db "vcvtsi2sd", 0
s_v3_0674: db "vcvttsd2si", 0
s_v3_0675: db "vcvtsd2si", 0
s_v3_0676: db "vsqrtsd", 0
s_v3_0677: db "vaddsd", 0
s_v3_0678: db "vmulsd", 0
s_v3_0679: db "vcvtsd2ss", 0
s_v3_0680: db "vsubsd", 0
s_v3_0681: db "vminsd", 0
s_v3_0682: db "vdivsd", 0
s_v3_0683: db "vmaxsd", 0
s_v3_0684: db "vpshuflw", 0
s_v3_0685: db "vhaddps", 0
s_v3_0686: db "vhsubps", 0
s_v3_0687: db "vcmpfalse_ossd", 0
s_v3_0688: db "vaddsubps", 0
s_v3_0689: db "vcvtpd2dq", 0
s_v3_0690: db "vlddqu", 0
s_v3_0691: db "vmovsd", 0
s_v3_0692: db "vmovsd", 0
s_v3_0693: db "vmovddup", 0
s_v3_0694: db "vcvtsi2sd", 0
s_v3_0695: db "vcvttsd2si", 0
s_v3_0696: db "vcvtsd2si", 0
s_v3_0697: db "vsqrtsd", 0
s_v3_0698: db "vaddsd", 0
s_v3_0699: db "vmulsd", 0
s_v3_0700: db "vcvtsd2ss", 0
s_v3_0701: db "vsubsd", 0
s_v3_0702: db "vminsd", 0
s_v3_0703: db "vdivsd", 0
s_v3_0704: db "vmaxsd", 0
s_v3_0705: db "vpshuflw", 0
s_v3_0706: db "vhaddps", 0
s_v3_0707: db "vhsubps", 0
s_v3_0708: db "kmovq", 0
s_v3_0709: db "kmovq", 0
s_v3_0710: db "vcmpfalse_ossd", 0
s_v3_0711: db "vaddsubps", 0
s_v3_0712: db "vcvtpd2dq", 0
s_v3_0713: db "vlddqu", 0
s_v3_0714: db "vmovsd", 0
s_v3_0715: db "vmovsd", 0
s_v3_0716: db "vmovddup", 0
s_v3_0717: db "vcvtsi2sd", 0
s_v3_0718: db "vcvttsd2si", 0
s_v3_0719: db "vcvtsd2si", 0
s_v3_0720: db "vsqrtsd", 0
s_v3_0721: db "vaddsd", 0
s_v3_0722: db "vmulsd", 0
s_v3_0723: db "vcvtsd2ss", 0
s_v3_0724: db "vsubsd", 0
s_v3_0725: db "vminsd", 0
s_v3_0726: db "vdivsd", 0
s_v3_0727: db "vmaxsd", 0
s_v3_0728: db "vpshuflw", 0
s_v3_0729: db "vhaddps", 0
s_v3_0730: db "vhsubps", 0
s_v3_0731: db "vcmpfalse_ossd", 0
s_v3_0732: db "vaddsubps", 0
s_v3_0733: db "vcvtpd2dq", 0
s_v3_0734: db "vlddqu", 0
s_v3_0735: db "andn", 0
s_v3_0736: db "bzhi", 0
s_v3_0737: db "bextr", 0
s_v3_0738: db "andn", 0
s_v3_0739: db "bzhi", 0
s_v3_0740: db "bextr", 0
s_v3_0741: db "vpshufb", 0
s_v3_0742: db "vphaddw", 0
s_v3_0743: db "vphaddd", 0
s_v3_0744: db "vphaddsw", 0
s_v3_0745: db "vpmaddubsw", 0
s_v3_0746: db "vphsubw", 0
s_v3_0747: db "vphsubd", 0
s_v3_0748: db "vphsubsw", 0
s_v3_0749: db "vpsignb", 0
s_v3_0750: db "vpsignw", 0
s_v3_0751: db "vpsignd", 0
s_v3_0752: db "vpmulhrsw", 0
s_v3_0753: db "vpermilps", 0
s_v3_0754: db "vpermilpd", 0
s_v3_0755: db "vtestps", 0
s_v3_0756: db "vtestpd", 0
s_v3_0757: db "vcvtph2ps", 0
s_v3_0758: db "vptest", 0
s_v3_0759: db "vbroadcastss", 0
s_v3_0760: db "vpabsb", 0
s_v3_0761: db "vpabsw", 0
s_v3_0762: db "vpabsd", 0
s_v3_0763: db "vpmovsxbw", 0
s_v3_0764: db "vpmovsxbd", 0
s_v3_0765: db "vpmovsxbq", 0
s_v3_0766: db "vpmovsxwd", 0
s_v3_0767: db "vpmovsxwq", 0
s_v3_0768: db "vpmovsxdq", 0
s_v3_0769: db "vpmuldq", 0
s_v3_0770: db "vpcmpeqq", 0
s_v3_0771: db "vmovntdqa", 0
s_v3_0772: db "vpackusdw", 0
s_v3_0773: db "vmaskmovps", 0
s_v3_0774: db "vmaskmovpd", 0
s_v3_0775: db "vmaskmovps", 0
s_v3_0776: db "vmaskmovpd", 0
s_v3_0777: db "vpmovzxbw", 0
s_v3_0778: db "vpmovzxbd", 0
s_v3_0779: db "vpmovzxbq", 0
s_v3_0780: db "vpmovzxwd", 0
s_v3_0781: db "vpmovzxwq", 0
s_v3_0782: db "vpmovzxdq", 0
s_v3_0783: db "vpcmpgtq", 0
s_v3_0784: db "vpminsb", 0
s_v3_0785: db "vpminsd", 0
s_v3_0786: db "vpminuw", 0
s_v3_0787: db "vpminud", 0
s_v3_0788: db "vpmaxsb", 0
s_v3_0789: db "vpmaxsd", 0
s_v3_0790: db "vpmaxuw", 0
s_v3_0791: db "vpmaxud", 0
s_v3_0792: db "vpmulld", 0
s_v3_0793: db "vphminposuw", 0
s_v3_0794: db "vpsrlvd", 0
s_v3_0795: db "vpsravd", 0
s_v3_0796: db "vpsllvd", 0
s_v3_0797: db "vpbroadcastd", 0
s_v3_0798: db "vpbroadcastq", 0
s_v3_0799: db "vpbroadcastb", 0
s_v3_0800: db "vpbroadcastw", 0
s_v3_0801: db "vpmaskmovd", 0
s_v3_0802: db "vpmaskmovd", 0
s_v3_0803: db "vfmaddsub132ps", 0
s_v3_0804: db "vfmsubadd132ps", 0
s_v3_0805: db "vfmadd132ps", 0
s_v3_0806: db "vfmadd132ss", 0
s_v3_0807: db "vfmsub132ps", 0
s_v3_0808: db "vfmsub132ss", 0
s_v3_0809: db "vfnmadd132ps", 0
s_v3_0810: db "vfnmadd132ss", 0
s_v3_0811: db "vfnmsub132ps", 0
s_v3_0812: db "vfnmsub132ss", 0
s_v3_0813: db "vfmaddsub213ps", 0
s_v3_0814: db "vfmsubadd213ps", 0
s_v3_0815: db "vfmadd213ps", 0
s_v3_0816: db "vfmadd213ss", 0
s_v3_0817: db "vfmsub213ps", 0
s_v3_0818: db "vfmsub213ss", 0
s_v3_0819: db "vfnmadd213ps", 0
s_v3_0820: db "vfnmadd213ss", 0
s_v3_0821: db "vfnmsub213ps", 0
s_v3_0822: db "vfnmsub213ss", 0
s_v3_0823: db "vfmaddsub231ps", 0
s_v3_0824: db "vfmsubadd231ps", 0
s_v3_0825: db "vfmadd231ps", 0
s_v3_0826: db "vfmadd231ss", 0
s_v3_0827: db "vfmsub231ps", 0
s_v3_0828: db "vfmsub231ss", 0
s_v3_0829: db "vfnmadd231ps", 0
s_v3_0830: db "vfnmadd231ss", 0
s_v3_0831: db "vfnmsub231ps", 0
s_v3_0832: db "vfnmsub231ss", 0
s_v3_0833: db "vgf2p8mulb", 0
s_v3_0834: db "vaesimc", 0
s_v3_0835: db "vaesenc", 0
s_v3_0836: db "vaesenclast", 0
s_v3_0837: db "vaesdec", 0
s_v3_0838: db "vaesdeclast", 0
s_v3_0839: db "shlx", 0
s_v3_0840: db "vpshufb", 0
s_v3_0841: db "vphaddw", 0
s_v3_0842: db "vphaddd", 0
s_v3_0843: db "vphaddsw", 0
s_v3_0844: db "vpmaddubsw", 0
s_v3_0845: db "vphsubw", 0
s_v3_0846: db "vphsubd", 0
s_v3_0847: db "vphsubsw", 0
s_v3_0848: db "vpsignb", 0
s_v3_0849: db "vpsignw", 0
s_v3_0850: db "vpsignd", 0
s_v3_0851: db "vpmulhrsw", 0
s_v3_0852: db "vpermilps", 0
s_v3_0853: db "vpermilpd", 0
s_v3_0854: db "vtestps", 0
s_v3_0855: db "vtestpd", 0
s_v3_0856: db "vcvtph2ps", 0
s_v3_0857: db "vpermps", 0
s_v3_0858: db "vptest", 0
s_v3_0859: db "vbroadcastss", 0
s_v3_0860: db "vbroadcastsd", 0
s_v3_0861: db "vbroadcastf128", 0
s_v3_0862: db "vpabsb", 0
s_v3_0863: db "vpabsw", 0
s_v3_0864: db "vpabsd", 0
s_v3_0865: db "vpmovsxbw", 0
s_v3_0866: db "vpmovsxbd", 0
s_v3_0867: db "vpmovsxbq", 0
s_v3_0868: db "vpmovsxwd", 0
s_v3_0869: db "vpmovsxwq", 0
s_v3_0870: db "vpmovsxdq", 0
s_v3_0871: db "vpmuldq", 0
s_v3_0872: db "vpcmpeqq", 0
s_v3_0873: db "vmovntdqa", 0
s_v3_0874: db "vpackusdw", 0
s_v3_0875: db "vmaskmovps", 0
s_v3_0876: db "vmaskmovpd", 0
s_v3_0877: db "vmaskmovps", 0
s_v3_0878: db "vmaskmovpd", 0
s_v3_0879: db "vpmovzxbw", 0
s_v3_0880: db "vpmovzxbd", 0
s_v3_0881: db "vpmovzxbq", 0
s_v3_0882: db "vpmovzxwd", 0
s_v3_0883: db "vpmovzxwq", 0
s_v3_0884: db "vpmovzxdq", 0
s_v3_0885: db "vpermd", 0
s_v3_0886: db "vpcmpgtq", 0
s_v3_0887: db "vpminsb", 0
s_v3_0888: db "vpminsd", 0
s_v3_0889: db "vpminuw", 0
s_v3_0890: db "vpminud", 0
s_v3_0891: db "vpmaxsb", 0
s_v3_0892: db "vpmaxsd", 0
s_v3_0893: db "vpmaxuw", 0
s_v3_0894: db "vpmaxud", 0
s_v3_0895: db "vpmulld", 0
s_v3_0896: db "vpsrlvd", 0
s_v3_0897: db "vpsravd", 0
s_v3_0898: db "vpsllvd", 0
s_v3_0899: db "vpbroadcastd", 0
s_v3_0900: db "vpbroadcastq", 0
s_v3_0901: db "vbroadcasti128", 0
s_v3_0902: db "vpbroadcastb", 0
s_v3_0903: db "vpbroadcastw", 0
s_v3_0904: db "vpmaskmovd", 0
s_v3_0905: db "vpmaskmovd", 0
s_v3_0906: db "vfmaddsub132ps", 0
s_v3_0907: db "vfmsubadd132ps", 0
s_v3_0908: db "vfmadd132ps", 0
s_v3_0909: db "vfmadd132ss", 0
s_v3_0910: db "vfmsub132ps", 0
s_v3_0911: db "vfmsub132ss", 0
s_v3_0912: db "vfnmadd132ps", 0
s_v3_0913: db "vfnmadd132ss", 0
s_v3_0914: db "vfnmsub132ps", 0
s_v3_0915: db "vfnmsub132ss", 0
s_v3_0916: db "vfmaddsub213ps", 0
s_v3_0917: db "vfmsubadd213ps", 0
s_v3_0918: db "vfmadd213ps", 0
s_v3_0919: db "vfmadd213ss", 0
s_v3_0920: db "vfmsub213ps", 0
s_v3_0921: db "vfmsub213ss", 0
s_v3_0922: db "vfnmadd213ps", 0
s_v3_0923: db "vfnmadd213ss", 0
s_v3_0924: db "vfnmsub213ps", 0
s_v3_0925: db "vfnmsub213ss", 0
s_v3_0926: db "vfmaddsub231ps", 0
s_v3_0927: db "vfmsubadd231ps", 0
s_v3_0928: db "vfmadd231ps", 0
s_v3_0929: db "vfmadd231ss", 0
s_v3_0930: db "vfmsub231ps", 0
s_v3_0931: db "vfmsub231ss", 0
s_v3_0932: db "vfnmadd231ps", 0
s_v3_0933: db "vfnmadd231ss", 0
s_v3_0934: db "vfnmsub231ps", 0
s_v3_0935: db "vfnmsub231ss", 0
s_v3_0936: db "vgf2p8mulb", 0
s_v3_0937: db "vaesenc", 0
s_v3_0938: db "vaesenclast", 0
s_v3_0939: db "vaesdec", 0
s_v3_0940: db "vaesdeclast", 0
s_v3_0941: db "vpshufb", 0
s_v3_0942: db "vphaddw", 0
s_v3_0943: db "vphaddd", 0
s_v3_0944: db "vphaddsw", 0
s_v3_0945: db "vpmaddubsw", 0
s_v3_0946: db "vphsubw", 0
s_v3_0947: db "vphsubsw", 0
s_v3_0948: db "vpsignb", 0
s_v3_0949: db "vpsignw", 0
s_v3_0950: db "vpsignd", 0
s_v3_0951: db "vpmulhrsw", 0
s_v3_0952: db "vptest", 0
s_v3_0953: db "vpabsb", 0
s_v3_0954: db "vpabsw", 0
s_v3_0955: db "vpabsd", 0
s_v3_0956: db "vpmovsxbw", 0
s_v3_0957: db "vpmovsxbd", 0
s_v3_0958: db "vpmovsxbq", 0
s_v3_0959: db "vpmovsxwd", 0
s_v3_0960: db "vpmovsxwq", 0
s_v3_0961: db "vpmovsxdq", 0
s_v3_0962: db "vpmuldq", 0
s_v3_0963: db "vpcmpeqq", 0
s_v3_0964: db "vmovntdqa", 0
s_v3_0965: db "vpmovzxbw", 0
s_v3_0966: db "vpmovzxbd", 0
s_v3_0967: db "vpmovzxbq", 0
s_v3_0968: db "vpmovzxwd", 0
s_v3_0969: db "vpmovzxwq", 0
s_v3_0970: db "vpmovzxdq", 0
s_v3_0971: db "vpcmpgtq", 0
s_v3_0972: db "vpminsb", 0
s_v3_0973: db "vpminsd", 0
s_v3_0974: db "vpminuw", 0
s_v3_0975: db "vpminud", 0
s_v3_0976: db "vpmaxsb", 0
s_v3_0977: db "vpmaxsd", 0
s_v3_0978: db "vpmaxuw", 0
s_v3_0979: db "vpmaxud", 0
s_v3_0980: db "vpmulld", 0
s_v3_0981: db "vphminposuw", 0
s_v3_0982: db "vpsrlvq", 0
s_v3_0983: db "vpsllvq", 0
s_v3_0984: db "vpmaskmovq", 0
s_v3_0985: db "vpmaskmovq", 0
s_v3_0986: db "vfmaddsub132pd", 0
s_v3_0987: db "vfmsubadd132pd", 0
s_v3_0988: db "vfmadd132pd", 0
s_v3_0989: db "vfmadd132sd", 0
s_v3_0990: db "vfmsub132pd", 0
s_v3_0991: db "vfmsub132sd", 0
s_v3_0992: db "vfnmadd132pd", 0
s_v3_0993: db "vfnmadd132sd", 0
s_v3_0994: db "vfnmsub132pd", 0
s_v3_0995: db "vfnmsub132sd", 0
s_v3_0996: db "vfmaddsub213pd", 0
s_v3_0997: db "vfmsubadd213pd", 0
s_v3_0998: db "vfmadd213pd", 0
s_v3_0999: db "vfmadd213sd", 0
s_v3_1000: db "vfmsub213pd", 0
s_v3_1001: db "vfmsub213sd", 0
s_v3_1002: db "vfnmadd213pd", 0
s_v3_1003: db "vfnmadd213sd", 0
s_v3_1004: db "vfnmsub213pd", 0
s_v3_1005: db "vfnmsub213sd", 0
s_v3_1006: db "vfmaddsub231pd", 0
s_v3_1007: db "vfmsubadd231pd", 0
s_v3_1008: db "vfmadd231pd", 0
s_v3_1009: db "vfmadd231sd", 0
s_v3_1010: db "vfmsub231pd", 0
s_v3_1011: db "vfmsub231sd", 0
s_v3_1012: db "vfnmadd231pd", 0
s_v3_1013: db "vfnmadd231sd", 0
s_v3_1014: db "vfnmsub231pd", 0
s_v3_1015: db "vfnmsub231sd", 0
s_v3_1016: db "vaesimc", 0
s_v3_1017: db "vaesenc", 0
s_v3_1018: db "vaesenclast", 0
s_v3_1019: db "vaesdec", 0
s_v3_1020: db "vaesdeclast", 0
s_v3_1021: db "shlx", 0
s_v3_1022: db "vpshufb", 0
s_v3_1023: db "vphaddw", 0
s_v3_1024: db "vphaddd", 0
s_v3_1025: db "vphaddsw", 0
s_v3_1026: db "vpmaddubsw", 0
s_v3_1027: db "vphsubw", 0
s_v3_1028: db "vphsubsw", 0
s_v3_1029: db "vpsignb", 0
s_v3_1030: db "vpsignw", 0
s_v3_1031: db "vpsignd", 0
s_v3_1032: db "vpmulhrsw", 0
s_v3_1033: db "vptest", 0
s_v3_1034: db "vpabsb", 0
s_v3_1035: db "vpabsw", 0
s_v3_1036: db "vpabsd", 0
s_v3_1037: db "vpmovsxbw", 0
s_v3_1038: db "vpmovsxbd", 0
s_v3_1039: db "vpmovsxbq", 0
s_v3_1040: db "vpmovsxwd", 0
s_v3_1041: db "vpmovsxwq", 0
s_v3_1042: db "vpmovsxdq", 0
s_v3_1043: db "vpmuldq", 0
s_v3_1044: db "vpcmpeqq", 0
s_v3_1045: db "vmovntdqa", 0
s_v3_1046: db "vpmovzxbw", 0
s_v3_1047: db "vpmovzxbd", 0
s_v3_1048: db "vpmovzxbq", 0
s_v3_1049: db "vpmovzxwd", 0
s_v3_1050: db "vpmovzxwq", 0
s_v3_1051: db "vpmovzxdq", 0
s_v3_1052: db "vpcmpgtq", 0
s_v3_1053: db "vpminsb", 0
s_v3_1054: db "vpminsd", 0
s_v3_1055: db "vpminuw", 0
s_v3_1056: db "vpminud", 0
s_v3_1057: db "vpmaxsb", 0
s_v3_1058: db "vpmaxsd", 0
s_v3_1059: db "vpmaxuw", 0
s_v3_1060: db "vpmaxud", 0
s_v3_1061: db "vpmulld", 0
s_v3_1062: db "vpsrlvq", 0
s_v3_1063: db "vpsllvq", 0
s_v3_1064: db "vpmaskmovq", 0
s_v3_1065: db "vpmaskmovq", 0
s_v3_1066: db "vfmaddsub132pd", 0
s_v3_1067: db "vfmsubadd132pd", 0
s_v3_1068: db "vfmadd132pd", 0
s_v3_1069: db "vfmadd132sd", 0
s_v3_1070: db "vfmsub132pd", 0
s_v3_1071: db "vfmsub132sd", 0
s_v3_1072: db "vfnmadd132pd", 0
s_v3_1073: db "vfnmadd132sd", 0
s_v3_1074: db "vfnmsub132pd", 0
s_v3_1075: db "vfnmsub132sd", 0
s_v3_1076: db "vfmaddsub213pd", 0
s_v3_1077: db "vfmsubadd213pd", 0
s_v3_1078: db "vfmadd213pd", 0
s_v3_1079: db "vfmadd213sd", 0
s_v3_1080: db "vfmsub213pd", 0
s_v3_1081: db "vfmsub213sd", 0
s_v3_1082: db "vfnmadd213pd", 0
s_v3_1083: db "vfnmadd213sd", 0
s_v3_1084: db "vfnmsub213pd", 0
s_v3_1085: db "vfnmsub213sd", 0
s_v3_1086: db "vfmaddsub231pd", 0
s_v3_1087: db "vfmsubadd231pd", 0
s_v3_1088: db "vfmadd231pd", 0
s_v3_1089: db "vfmadd231sd", 0
s_v3_1090: db "vfmsub231pd", 0
s_v3_1091: db "vfmsub231sd", 0
s_v3_1092: db "vfnmadd231pd", 0
s_v3_1093: db "vfnmadd231sd", 0
s_v3_1094: db "vfnmsub231pd", 0
s_v3_1095: db "vfnmsub231sd", 0
s_v3_1096: db "vaesenc", 0
s_v3_1097: db "vaesenclast", 0
s_v3_1098: db "vaesdec", 0
s_v3_1099: db "vaesdeclast", 0
s_v3_1100: db "pext", 0
s_v3_1101: db "sarx", 0
s_v3_1102: db "pext", 0
s_v3_1103: db "sarx", 0
s_v3_1104: db "pdep", 0
s_v3_1105: db "mulx", 0
s_v3_1106: db "shrx", 0
s_v3_1107: db "pdep", 0
s_v3_1108: db "mulx", 0
s_v3_1109: db "shrx", 0
s_v3_1110: db "vpblendd", 0
s_v3_1111: db "vpermilps", 0
s_v3_1112: db "vpermilpd", 0
s_v3_1113: db "vroundps", 0
s_v3_1114: db "vroundpd", 0
s_v3_1115: db "vroundss", 0
s_v3_1116: db "vroundsd", 0
s_v3_1117: db "vblendps", 0
s_v3_1118: db "vblendpd", 0
s_v3_1119: db "vpblendw", 0
s_v3_1120: db "vpalignr", 0
s_v3_1121: db "vpextrb", 0
s_v3_1122: db "vpextrw", 0
s_v3_1123: db "vpextrd", 0
s_v3_1124: db "vextractps", 0
s_v3_1125: db "vcvtps2ph", 0
s_v3_1126: db "vpinsrb", 0
s_v3_1127: db "vinsertps", 0
s_v3_1128: db "vpinsrd", 0
s_v3_1129: db "kshiftrb", 0
s_v3_1130: db "kshiftrd", 0
s_v3_1131: db "kshiftlb", 0
s_v3_1132: db "kshiftld", 0
s_v3_1133: db "vdpps", 0
s_v3_1134: db "vdppd", 0
s_v3_1135: db "vmpsadbw", 0
s_v3_1136: db "vpclmulqdq", 0
s_v3_1137: db "vpermil2ps", 0
s_v3_1138: db "vpermil2pd", 0
s_v3_1139: db "vblendvps", 0
s_v3_1140: db "vblendvpd", 0
s_v3_1141: db "vpblendvb", 0
s_v3_1142: db "vfmaddsubps", 0
s_v3_1143: db "vfmaddsubpd", 0
s_v3_1144: db "vfmsubaddps", 0
s_v3_1145: db "vfmsubaddpd", 0
s_v3_1146: db "vpcmpestrm", 0
s_v3_1147: db "vpcmpestri", 0
s_v3_1148: db "vpcmpistrm", 0
s_v3_1149: db "vpcmpistri", 0
s_v3_1150: db "vfmaddps", 0
s_v3_1151: db "vfmaddpd", 0
s_v3_1152: db "vfmaddss", 0
s_v3_1153: db "vfmaddsd", 0
s_v3_1154: db "vfmsubps", 0
s_v3_1155: db "vfmsubpd", 0
s_v3_1156: db "vfmsubss", 0
s_v3_1157: db "vfmsubsd", 0
s_v3_1158: db "vfnmaddps", 0
s_v3_1159: db "vfnmaddpd", 0
s_v3_1160: db "vfnmaddss", 0
s_v3_1161: db "vfnmaddsd", 0
s_v3_1162: db "vfnmsubps", 0
s_v3_1163: db "vfnmsubpd", 0
s_v3_1164: db "vfnmsubss", 0
s_v3_1165: db "vfnmsubsd", 0
s_v3_1166: db "vaeskeygenassist", 0
s_v3_1167: db "vpblendd", 0
s_v3_1168: db "vpermilps", 0
s_v3_1169: db "vpermilpd", 0
s_v3_1170: db "vperm2f128", 0
s_v3_1171: db "vroundps", 0
s_v3_1172: db "vroundpd", 0
s_v3_1173: db "vroundss", 0
s_v3_1174: db "vroundsd", 0
s_v3_1175: db "vblendps", 0
s_v3_1176: db "vblendpd", 0
s_v3_1177: db "vpblendw", 0
s_v3_1178: db "vpalignr", 0
s_v3_1179: db "vinsertf128", 0
s_v3_1180: db "vextractf128", 0
s_v3_1181: db "vcvtps2ph", 0
s_v3_1182: db "vinserti128", 0
s_v3_1183: db "vextracti128", 0
s_v3_1184: db "vdpps", 0
s_v3_1185: db "vmpsadbw", 0
s_v3_1186: db "vpclmulqdq", 0
s_v3_1187: db "vperm2i128", 0
s_v3_1188: db "vpermil2ps", 0
s_v3_1189: db "vpermil2pd", 0
s_v3_1190: db "vblendvps", 0
s_v3_1191: db "vblendvpd", 0
s_v3_1192: db "vpblendvb", 0
s_v3_1193: db "vfmaddsubps", 0
s_v3_1194: db "vfmaddsubpd", 0
s_v3_1195: db "vfmsubaddps", 0
s_v3_1196: db "vfmsubaddpd", 0
s_v3_1197: db "vfmaddps", 0
s_v3_1198: db "vfmaddpd", 0
s_v3_1199: db "vfmaddss", 0
s_v3_1200: db "vfmaddsd", 0
s_v3_1201: db "vfmsubps", 0
s_v3_1202: db "vfmsubpd", 0
s_v3_1203: db "vfmsubss", 0
s_v3_1204: db "vfmsubsd", 0
s_v3_1205: db "vfnmaddps", 0
s_v3_1206: db "vfnmaddpd", 0
s_v3_1207: db "vfnmaddss", 0
s_v3_1208: db "vfnmaddsd", 0
s_v3_1209: db "vfnmsubps", 0
s_v3_1210: db "vfnmsubpd", 0
s_v3_1211: db "vfnmsubss", 0
s_v3_1212: db "vfnmsubsd", 0
s_v3_1213: db "vroundps", 0
s_v3_1214: db "vroundpd", 0
s_v3_1215: db "vroundss", 0
s_v3_1216: db "vroundsd", 0
s_v3_1217: db "vblendps", 0
s_v3_1218: db "vblendpd", 0
s_v3_1219: db "vpblendw", 0
s_v3_1220: db "vpalignr", 0
s_v3_1221: db "vpextrq", 0
s_v3_1222: db "vextractps", 0
s_v3_1223: db "vinsertps", 0
s_v3_1224: db "vpinsrq", 0
s_v3_1225: db "kshiftrw", 0
s_v3_1226: db "kshiftrq", 0
s_v3_1227: db "kshiftlw", 0
s_v3_1228: db "kshiftlq", 0
s_v3_1229: db "vdpps", 0
s_v3_1230: db "vdppd", 0
s_v3_1231: db "vmpsadbw", 0
s_v3_1232: db "vpclmulqdq", 0
s_v3_1233: db "vpermil2ps", 0
s_v3_1234: db "vpermil2pd", 0
s_v3_1235: db "vfmaddsubps", 0
s_v3_1236: db "vfmaddsubpd", 0
s_v3_1237: db "vfmsubaddps", 0
s_v3_1238: db "vfmsubaddpd", 0
s_v3_1239: db "vfmaddps", 0
s_v3_1240: db "vfmaddpd", 0
s_v3_1241: db "vfmaddss", 0
s_v3_1242: db "vfmaddsd", 0
s_v3_1243: db "vfmsubps", 0
s_v3_1244: db "vfmsubpd", 0
s_v3_1245: db "vfmsubss", 0
s_v3_1246: db "vfmsubsd", 0
s_v3_1247: db "vfnmaddps", 0
s_v3_1248: db "vfnmaddpd", 0
s_v3_1249: db "vfnmaddss", 0
s_v3_1250: db "vfnmaddsd", 0
s_v3_1251: db "vfnmsubps", 0
s_v3_1252: db "vfnmsubpd", 0
s_v3_1253: db "vfnmsubss", 0
s_v3_1254: db "vfnmsubsd", 0
s_v3_1255: db "vgf2p8affineqb", 0
s_v3_1256: db "vgf2p8affineinvqb", 0
s_v3_1257: db "vaeskeygenassist", 0
s_v3_1258: db "vpermq", 0
s_v3_1259: db "vpermpd", 0
s_v3_1260: db "vroundps", 0
s_v3_1261: db "vroundpd", 0
s_v3_1262: db "vroundss", 0
s_v3_1263: db "vroundsd", 0
s_v3_1264: db "vblendps", 0
s_v3_1265: db "vblendpd", 0
s_v3_1266: db "vpblendw", 0
s_v3_1267: db "vpalignr", 0
s_v3_1268: db "vdpps", 0
s_v3_1269: db "vmpsadbw", 0
s_v3_1270: db "vpclmulqdq", 0
s_v3_1271: db "vpermil2ps", 0
s_v3_1272: db "vpermil2pd", 0
s_v3_1273: db "vfmaddsubps", 0
s_v3_1274: db "vfmaddsubpd", 0
s_v3_1275: db "vfmsubaddps", 0
s_v3_1276: db "vfmsubaddpd", 0
s_v3_1277: db "vfmaddps", 0
s_v3_1278: db "vfmaddpd", 0
s_v3_1279: db "vfmaddss", 0
s_v3_1280: db "vfmaddsd", 0
s_v3_1281: db "vfmsubps", 0
s_v3_1282: db "vfmsubpd", 0
s_v3_1283: db "vfmsubss", 0
s_v3_1284: db "vfmsubsd", 0
s_v3_1285: db "vfnmaddps", 0
s_v3_1286: db "vfnmaddpd", 0
s_v3_1287: db "vfnmaddss", 0
s_v3_1288: db "vfnmaddsd", 0
s_v3_1289: db "vfnmsubps", 0
s_v3_1290: db "vfnmsubpd", 0
s_v3_1291: db "vfnmsubss", 0
s_v3_1292: db "vfnmsubsd", 0
s_v3_1293: db "vgf2p8affineqb", 0
s_v3_1294: db "vgf2p8affineinvqb", 0
s_v3_1295: db "rorx", 0
s_v3_1296: db "rorx", 0
s_v3_1297: db "vldmxcsr", 0
s_v3_1298: db "vstmxcsr", 0
s_v3_1299: db "vldmxcsr", 0
s_v3_1300: db "vstmxcsr", 0
s_v3_1301: db "vpsrlw", 0
s_v3_1302: db "vpsraw", 0
s_v3_1303: db "vpsllw", 0
s_v3_1304: db "vpsrld", 0
s_v3_1305: db "vpsrad", 0
s_v3_1306: db "vpslld", 0
s_v3_1307: db "vpsrlq", 0
s_v3_1308: db "vpsrldq", 0
s_v3_1309: db "vpsllq", 0
s_v3_1310: db "vpslldq", 0
s_v3_1311: db "vpsrlw", 0
s_v3_1312: db "vpsraw", 0
s_v3_1313: db "vpsllw", 0
s_v3_1314: db "vpsrld", 0
s_v3_1315: db "vpsrad", 0
s_v3_1316: db "vpslld", 0
s_v3_1317: db "vpsrlq", 0
s_v3_1318: db "vpsrldq", 0
s_v3_1319: db "vpsllq", 0
s_v3_1320: db "vpslldq", 0
s_v3_1321: db "vpsrlw", 0
s_v3_1322: db "vpsraw", 0
s_v3_1323: db "vpsllw", 0
s_v3_1324: db "vpsrld", 0
s_v3_1325: db "vpsrad", 0
s_v3_1326: db "vpslld", 0
s_v3_1327: db "vpsrlq", 0
s_v3_1328: db "vpsrldq", 0
s_v3_1329: db "vpsllq", 0
s_v3_1330: db "vpslldq", 0
s_v3_1331: db "vpsrlw", 0
s_v3_1332: db "vpsraw", 0
s_v3_1333: db "vpsllw", 0
s_v3_1334: db "vpsrld", 0
s_v3_1335: db "vpsrad", 0
s_v3_1336: db "vpslld", 0
s_v3_1337: db "vpsrlq", 0
s_v3_1338: db "vpsrldq", 0
s_v3_1339: db "vpsllq", 0
s_v3_1340: db "vpslldq", 0
s_v3_1341: db "blsr", 0
s_v3_1342: db "blsmsk", 0
s_v3_1343: db "blsi", 0
s_v3_1344: db "blsr", 0
s_v3_1345: db "blsmsk", 0
s_v3_1346: db "blsi", 0

align 8
vex3_desc:
vex3_d_0000:
    dq s_v3_0000
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0001:
    dq s_v3_0001
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0002:
    dq s_v3_0002
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0003:
    dq s_v3_0003
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0004:
    dq s_v3_0004
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0005:
    dq s_v3_0005
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0006:
    dq s_v3_0006
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0007:
    dq s_v3_0007
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0008:
    dq s_v3_0008
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0009:
    dq s_v3_0009
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0010:
    dq s_v3_0010
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0011:
    dq s_v3_0011
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0012:
    dq s_v3_0012
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0013:
    dq s_v3_0013
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0014:
    dq s_v3_0014
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0015:
    dq s_v3_0015
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0016:
    dq s_v3_0016
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0017:
    dq s_v3_0017
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0018:
    dq s_v3_0018
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0019:
    dq s_v3_0019
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0020:
    dq s_v3_0020
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0021:
    dq s_v3_0021
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0022:
    dq s_v3_0022
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0023:
    dq s_v3_0023
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0024:
    dq s_v3_0024
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0025:
    dq s_v3_0025
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0026:
    dq s_v3_0026
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0027:
    dq s_v3_0027
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0028:
    dq s_v3_0028
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0029:
    dq s_v3_0029
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0030:
    dq s_v3_0030
    db 128, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0031:
    dq s_v3_0031
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0032:
    dq s_v3_0032
    db 138, 3, 5, 1, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0033:
    dq s_v3_0033
    db 138, 1, 4, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0034:
    dq s_v3_0034
    db 138, 1, 3, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0035:
    dq s_v3_0035
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0036:
    dq s_v3_0036
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0037:
    dq s_v3_0037
    db 27, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0038:
    dq s_v3_0038
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_0039:
    dq s_v3_0039
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0040:
    dq s_v3_0040
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0041:
    dq s_v3_0041
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0042:
    dq s_v3_0042
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0043:
    dq s_v3_0043
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0044:
    dq s_v3_0044
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0045:
    dq s_v3_0045
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0046:
    dq s_v3_0046
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0047:
    dq s_v3_0047
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0048:
    dq s_v3_0048
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0049:
    dq s_v3_0049
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0050:
    dq s_v3_0050
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0051:
    dq s_v3_0051
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0052:
    dq s_v3_0052
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0053:
    dq s_v3_0053
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0054:
    dq s_v3_0054
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0055:
    dq s_v3_0055
    db 138, 1, 3, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0056:
    dq s_v3_0056
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0057:
    dq s_v3_0057
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0058:
    dq s_v3_0058
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0059:
    dq s_v3_0059
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0060:
    dq s_v3_0060
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0061:
    dq s_v3_0061
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0062:
    dq s_v3_0062
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0063:
    dq s_v3_0063
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0064:
    dq s_v3_0064
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0065:
    dq s_v3_0065
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0066:
    dq s_v3_0066
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0067:
    dq s_v3_0067
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0068:
    dq s_v3_0068
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0069:
    dq s_v3_0069
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0070:
    dq s_v3_0070
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0071:
    dq s_v3_0071
    db 128, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0072:
    dq s_v3_0072
    db 27, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0073:
    dq s_v3_0073
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_0074:
    dq s_v3_0074
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0075:
    dq s_v3_0075
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0076:
    dq s_v3_0076
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0077:
    dq s_v3_0077
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0078:
    dq s_v3_0078
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0079:
    dq s_v3_0079
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0080:
    dq s_v3_0080
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0081:
    dq s_v3_0081
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0082:
    dq s_v3_0082
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0083:
    dq s_v3_0083
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0084:
    dq s_v3_0084
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0085:
    dq s_v3_0085
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0086:
    dq s_v3_0086
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0087:
    dq s_v3_0087
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0088:
    dq s_v3_0088
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0089:
    dq s_v3_0089
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0090:
    dq s_v3_0090
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0091:
    dq s_v3_0091
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0092:
    dq s_v3_0092
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0093:
    dq s_v3_0093
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0094:
    dq s_v3_0094
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0095:
    dq s_v3_0095
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0096:
    dq s_v3_0096
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0097:
    dq s_v3_0097
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0098:
    dq s_v3_0098
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0099:
    dq s_v3_0099
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0100:
    dq s_v3_0100
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0101:
    dq s_v3_0101
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0102:
    dq s_v3_0102
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0103:
    dq s_v3_0103
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0104:
    dq s_v3_0104
    db 192, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0105:
    dq s_v3_0105
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0106:
    dq s_v3_0106
    db 138, 3, 5, 1, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0107:
    dq s_v3_0107
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0108:
    dq s_v3_0108
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0109:
    dq s_v3_0109
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0110:
    dq s_v3_0110
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0111:
    dq s_v3_0111
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0112:
    dq s_v3_0112
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0113:
    dq s_v3_0113
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0114:
    dq s_v3_0114
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0115:
    dq s_v3_0115
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0116:
    dq s_v3_0116
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0117:
    dq s_v3_0117
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0118:
    dq s_v3_0118
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0119:
    dq s_v3_0119
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0120:
    dq s_v3_0120
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0121:
    dq s_v3_0121
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0122:
    dq s_v3_0122
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0123:
    dq s_v3_0123
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0124:
    dq s_v3_0124
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0125:
    dq s_v3_0125
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0126:
    dq s_v3_0126
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0127:
    dq s_v3_0127
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0128:
    dq s_v3_0128
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0129:
    dq s_v3_0129
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0130:
    dq s_v3_0130
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0131:
    dq s_v3_0131
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0132:
    dq s_v3_0132
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0133:
    dq s_v3_0133
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0134:
    dq s_v3_0134
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0135:
    dq s_v3_0135
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0136:
    dq s_v3_0136
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0137:
    dq s_v3_0137
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0138:
    dq s_v3_0138
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0139:
    dq s_v3_0139
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0140:
    dq s_v3_0140
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0141:
    dq s_v3_0141
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0142:
    dq s_v3_0142
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0143:
    dq s_v3_0143
    db 192, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0144:
    dq s_v3_0144
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0145:
    dq s_v3_0145
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0146:
    dq s_v3_0146
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0147:
    dq s_v3_0147
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0148:
    dq s_v3_0148
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0149:
    dq s_v3_0149
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0150:
    dq s_v3_0150
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0151:
    dq s_v3_0151
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0152:
    dq s_v3_0152
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0153:
    dq s_v3_0153
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0154:
    dq s_v3_0154
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0155:
    dq s_v3_0155
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0156:
    dq s_v3_0156
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0157:
    dq s_v3_0157
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0158:
    dq s_v3_0158
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0159:
    dq s_v3_0159
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0160:
    dq s_v3_0160
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0161:
    dq s_v3_0161
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0162:
    dq s_v3_0162
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0163:
    dq s_v3_0163
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0164:
    dq s_v3_0164
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0165:
    dq s_v3_0165
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0166:
    dq s_v3_0166
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0167:
    dq s_v3_0167
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0168:
    dq s_v3_0168
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0169:
    dq s_v3_0169
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0170:
    dq s_v3_0170
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0171:
    dq s_v3_0171
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0172:
    dq s_v3_0172
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0173:
    dq s_v3_0173
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0174:
    dq s_v3_0174
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0175:
    dq s_v3_0175
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0176:
    dq s_v3_0176
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0177:
    dq s_v3_0177
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0178:
    dq s_v3_0178
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0179:
    dq s_v3_0179
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0180:
    dq s_v3_0180
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0181:
    dq s_v3_0181
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0182:
    dq s_v3_0182
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0183:
    dq s_v3_0183
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0184:
    dq s_v3_0184
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0185:
    dq s_v3_0185
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0186:
    dq s_v3_0186
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0187:
    dq s_v3_0187
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0188:
    dq s_v3_0188
    db 138, 1, 1, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0189:
    dq s_v3_0189
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0190:
    dq s_v3_0190
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0191:
    dq s_v3_0191
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0192:
    dq s_v3_0192
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0193:
    dq s_v3_0193
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0194:
    dq s_v3_0194
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0195:
    dq s_v3_0195
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0196:
    dq s_v3_0196
    db 138, 3, 3, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0197:
    dq s_v3_0197
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0198:
    dq s_v3_0198
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0199:
    dq s_v3_0199
    db 138, 3, 5, 1, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0200:
    dq s_v3_0200
    db 138, 1, 4, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0201:
    dq s_v3_0201
    db 138, 1, 3, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0202:
    dq s_v3_0202
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0203:
    dq s_v3_0203
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0204:
    dq s_v3_0204
    db 27, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0205:
    dq s_v3_0205
    db 28, 1, 1, 2, 1
    db 3, 3, 4, 8
    db 0, 0, 0
vex3_d_0206:
    dq s_v3_0206
    db 155, 1, 3, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0207:
    dq s_v3_0207
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_0208:
    dq s_v3_0208
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0209:
    dq s_v3_0209
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0210:
    dq s_v3_0210
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0211:
    dq s_v3_0211
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0212:
    dq s_v3_0212
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0213:
    dq s_v3_0213
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0214:
    dq s_v3_0214
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0215:
    dq s_v3_0215
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0216:
    dq s_v3_0216
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0217:
    dq s_v3_0217
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0218:
    dq s_v3_0218
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0219:
    dq s_v3_0219
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0220:
    dq s_v3_0220
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0221:
    dq s_v3_0221
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0222:
    dq s_v3_0222
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0223:
    dq s_v3_0223
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0224:
    dq s_v3_0224
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0225:
    dq s_v3_0225
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0226:
    dq s_v3_0226
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0227:
    dq s_v3_0227
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0228:
    dq s_v3_0228
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0229:
    dq s_v3_0229
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0230:
    dq s_v3_0230
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0231:
    dq s_v3_0231
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0232:
    dq s_v3_0232
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0233:
    dq s_v3_0233
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0234:
    dq s_v3_0234
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0235:
    dq s_v3_0235
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0236:
    dq s_v3_0236
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0237:
    dq s_v3_0237
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0238:
    dq s_v3_0238
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0239:
    dq s_v3_0239
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0240:
    dq s_v3_0240
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0241:
    dq s_v3_0241
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0242:
    dq s_v3_0242
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0243:
    dq s_v3_0243
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0244:
    dq s_v3_0244
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0245:
    dq s_v3_0245
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0246:
    dq s_v3_0246
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0247:
    dq s_v3_0247
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0248:
    dq s_v3_0248
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0249:
    dq s_v3_0249
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0250:
    dq s_v3_0250
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0251:
    dq s_v3_0251
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0252:
    dq s_v3_0252
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0253:
    dq s_v3_0253
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0254:
    dq s_v3_0254
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0255:
    dq s_v3_0255
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0256:
    dq s_v3_0256
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0257:
    dq s_v3_0257
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0258:
    dq s_v3_0258
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0259:
    dq s_v3_0259
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0260:
    dq s_v3_0260
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0261:
    dq s_v3_0261
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0262:
    dq s_v3_0262
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0263:
    dq s_v3_0263
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0264:
    dq s_v3_0264
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0265:
    dq s_v3_0265
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0266:
    dq s_v3_0266
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0267:
    dq s_v3_0267
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0268:
    dq s_v3_0268
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0269:
    dq s_v3_0269
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0270:
    dq s_v3_0270
    db 138, 1, 3, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0271:
    dq s_v3_0271
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0272:
    dq s_v3_0272
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0273:
    dq s_v3_0273
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0274:
    dq s_v3_0274
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0275:
    dq s_v3_0275
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0276:
    dq s_v3_0276
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0277:
    dq s_v3_0277
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0278:
    dq s_v3_0278
    db 138, 1, 1, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0279:
    dq s_v3_0279
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0280:
    dq s_v3_0280
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0281:
    dq s_v3_0281
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0282:
    dq s_v3_0282
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0283:
    dq s_v3_0283
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0284:
    dq s_v3_0284
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0285:
    dq s_v3_0285
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0286:
    dq s_v3_0286
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0287:
    dq s_v3_0287
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0288:
    dq s_v3_0288
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0289:
    dq s_v3_0289
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0290:
    dq s_v3_0290
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0291:
    dq s_v3_0291
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0292:
    dq s_v3_0292
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0293:
    dq s_v3_0293
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0294:
    dq s_v3_0294
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0295:
    dq s_v3_0295
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0296:
    dq s_v3_0296
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0297:
    dq s_v3_0297
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0298:
    dq s_v3_0298
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0299:
    dq s_v3_0299
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0300:
    dq s_v3_0300
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0301:
    dq s_v3_0301
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0302:
    dq s_v3_0302
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0303:
    dq s_v3_0303
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0304:
    dq s_v3_0304
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0305:
    dq s_v3_0305
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0306:
    dq s_v3_0306
    db 27, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0307:
    dq s_v3_0307
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_0308:
    dq s_v3_0308
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0309:
    dq s_v3_0309
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0310:
    dq s_v3_0310
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0311:
    dq s_v3_0311
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0312:
    dq s_v3_0312
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0313:
    dq s_v3_0313
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0314:
    dq s_v3_0314
    db 138, 1, 3, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0315:
    dq s_v3_0315
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0316:
    dq s_v3_0316
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0317:
    dq s_v3_0317
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0318:
    dq s_v3_0318
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0319:
    dq s_v3_0319
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0320:
    dq s_v3_0320
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0321:
    dq s_v3_0321
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0322:
    dq s_v3_0322
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0323:
    dq s_v3_0323
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0324:
    dq s_v3_0324
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0325:
    dq s_v3_0325
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0326:
    dq s_v3_0326
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0327:
    dq s_v3_0327
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0328:
    dq s_v3_0328
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0329:
    dq s_v3_0329
    db 138, 1, 1, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0330:
    dq s_v3_0330
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0331:
    dq s_v3_0331
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0332:
    dq s_v3_0332
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0333:
    dq s_v3_0333
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0334:
    dq s_v3_0334
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0335:
    dq s_v3_0335
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0336:
    dq s_v3_0336
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0337:
    dq s_v3_0337
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0338:
    dq s_v3_0338
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0339:
    dq s_v3_0339
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0340:
    dq s_v3_0340
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0341:
    dq s_v3_0341
    db 11, 1, 2, 2, 2
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0342:
    dq s_v3_0342
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0343:
    dq s_v3_0343
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0344:
    dq s_v3_0344
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0345:
    dq s_v3_0345
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0346:
    dq s_v3_0346
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0347:
    dq s_v3_0347
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0348:
    dq s_v3_0348
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0349:
    dq s_v3_0349
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0350:
    dq s_v3_0350
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0351:
    dq s_v3_0351
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0352:
    dq s_v3_0352
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0353:
    dq s_v3_0353
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0354:
    dq s_v3_0354
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0355:
    dq s_v3_0355
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0356:
    dq s_v3_0356
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0357:
    dq s_v3_0357
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0358:
    dq s_v3_0358
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0359:
    dq s_v3_0359
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0360:
    dq s_v3_0360
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0361:
    dq s_v3_0361
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0362:
    dq s_v3_0362
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0363:
    dq s_v3_0363
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0364:
    dq s_v3_0364
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0365:
    dq s_v3_0365
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0366:
    dq s_v3_0366
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0367:
    dq s_v3_0367
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0368:
    dq s_v3_0368
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0369:
    dq s_v3_0369
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0370:
    dq s_v3_0370
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0371:
    dq s_v3_0371
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0372:
    dq s_v3_0372
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0373:
    dq s_v3_0373
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0374:
    dq s_v3_0374
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0375:
    dq s_v3_0375
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0376:
    dq s_v3_0376
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0377:
    dq s_v3_0377
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0378:
    dq s_v3_0378
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0379:
    dq s_v3_0379
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0380:
    dq s_v3_0380
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0381:
    dq s_v3_0381
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0382:
    dq s_v3_0382
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0383:
    dq s_v3_0383
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0384:
    dq s_v3_0384
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0385:
    dq s_v3_0385
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0386:
    dq s_v3_0386
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0387:
    dq s_v3_0387
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0388:
    dq s_v3_0388
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0389:
    dq s_v3_0389
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0390:
    dq s_v3_0390
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0391:
    dq s_v3_0391
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0392:
    dq s_v3_0392
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0393:
    dq s_v3_0393
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0394:
    dq s_v3_0394
    db 138, 1, 1, 3, 9
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0395:
    dq s_v3_0395
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0396:
    dq s_v3_0396
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0397:
    dq s_v3_0397
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0398:
    dq s_v3_0398
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0399:
    dq s_v3_0399
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0400:
    dq s_v3_0400
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0401:
    dq s_v3_0401
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0402:
    dq s_v3_0402
    db 138, 3, 9, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0403:
    dq s_v3_0403
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0404:
    dq s_v3_0404
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0405:
    dq s_v3_0405
    db 138, 3, 5, 1, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0406:
    dq s_v3_0406
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0407:
    dq s_v3_0407
    db 138, 1, 4, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0408:
    dq s_v3_0408
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0409:
    dq s_v3_0409
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0410:
    dq s_v3_0410
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0411:
    dq s_v3_0411
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0412:
    dq s_v3_0412
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0413:
    dq s_v3_0413
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0414:
    dq s_v3_0414
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0415:
    dq s_v3_0415
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0416:
    dq s_v3_0416
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0417:
    dq s_v3_0417
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0418:
    dq s_v3_0418
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0419:
    dq s_v3_0419
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0420:
    dq s_v3_0420
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0421:
    dq s_v3_0421
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0422:
    dq s_v3_0422
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0423:
    dq s_v3_0423
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0424:
    dq s_v3_0424
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0425:
    dq s_v3_0425
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0426:
    dq s_v3_0426
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0427:
    dq s_v3_0427
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0428:
    dq s_v3_0428
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0429:
    dq s_v3_0429
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0430:
    dq s_v3_0430
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0431:
    dq s_v3_0431
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0432:
    dq s_v3_0432
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0433:
    dq s_v3_0433
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0434:
    dq s_v3_0434
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0435:
    dq s_v3_0435
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0436:
    dq s_v3_0436
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0437:
    dq s_v3_0437
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0438:
    dq s_v3_0438
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0439:
    dq s_v3_0439
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0440:
    dq s_v3_0440
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0441:
    dq s_v3_0441
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0442:
    dq s_v3_0442
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0443:
    dq s_v3_0443
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0444:
    dq s_v3_0444
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0445:
    dq s_v3_0445
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0446:
    dq s_v3_0446
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0447:
    dq s_v3_0447
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0448:
    dq s_v3_0448
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0449:
    dq s_v3_0449
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0450:
    dq s_v3_0450
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0451:
    dq s_v3_0451
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0452:
    dq s_v3_0452
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0453:
    dq s_v3_0453
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0454:
    dq s_v3_0454
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0455:
    dq s_v3_0455
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0456:
    dq s_v3_0456
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0457:
    dq s_v3_0457
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0458:
    dq s_v3_0458
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0459:
    dq s_v3_0459
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0460:
    dq s_v3_0460
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0461:
    dq s_v3_0461
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0462:
    dq s_v3_0462
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0463:
    dq s_v3_0463
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0464:
    dq s_v3_0464
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0465:
    dq s_v3_0465
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0466:
    dq s_v3_0466
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0467:
    dq s_v3_0467
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0468:
    dq s_v3_0468
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0469:
    dq s_v3_0469
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0470:
    dq s_v3_0470
    db 11, 1, 4, 2, 4
    db 3, 4, 0, 0
    db 0, 0, 0
vex3_d_0471:
    dq s_v3_0471
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0472:
    dq s_v3_0472
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0473:
    dq s_v3_0473
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0474:
    dq s_v3_0474
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0475:
    dq s_v3_0475
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0476:
    dq s_v3_0476
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0477:
    dq s_v3_0477
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0478:
    dq s_v3_0478
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0479:
    dq s_v3_0479
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0480:
    dq s_v3_0480
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0481:
    dq s_v3_0481
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0482:
    dq s_v3_0482
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0483:
    dq s_v3_0483
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0484:
    dq s_v3_0484
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0485:
    dq s_v3_0485
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0486:
    dq s_v3_0486
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0487:
    dq s_v3_0487
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0488:
    dq s_v3_0488
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0489:
    dq s_v3_0489
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0490:
    dq s_v3_0490
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0491:
    dq s_v3_0491
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0492:
    dq s_v3_0492
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0493:
    dq s_v3_0493
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0494:
    dq s_v3_0494
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0495:
    dq s_v3_0495
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0496:
    dq s_v3_0496
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0497:
    dq s_v3_0497
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0498:
    dq s_v3_0498
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0499:
    dq s_v3_0499
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0500:
    dq s_v3_0500
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0501:
    dq s_v3_0501
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0502:
    dq s_v3_0502
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0503:
    dq s_v3_0503
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0504:
    dq s_v3_0504
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0505:
    dq s_v3_0505
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0506:
    dq s_v3_0506
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0507:
    dq s_v3_0507
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0508:
    dq s_v3_0508
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0509:
    dq s_v3_0509
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0510:
    dq s_v3_0510
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0511:
    dq s_v3_0511
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0512:
    dq s_v3_0512
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0513:
    dq s_v3_0513
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0514:
    dq s_v3_0514
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0515:
    dq s_v3_0515
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0516:
    dq s_v3_0516
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0517:
    dq s_v3_0517
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0518:
    dq s_v3_0518
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0519:
    dq s_v3_0519
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0520:
    dq s_v3_0520
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0521:
    dq s_v3_0521
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0522:
    dq s_v3_0522
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0523:
    dq s_v3_0523
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0524:
    dq s_v3_0524
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0525:
    dq s_v3_0525
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0526:
    dq s_v3_0526
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0527:
    dq s_v3_0527
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0528:
    dq s_v3_0528
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0529:
    dq s_v3_0529
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0530:
    dq s_v3_0530
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0531:
    dq s_v3_0531
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0532:
    dq s_v3_0532
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0533:
    dq s_v3_0533
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0534:
    dq s_v3_0534
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0535:
    dq s_v3_0535
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0536:
    dq s_v3_0536
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0537:
    dq s_v3_0537
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0538:
    dq s_v3_0538
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0539:
    dq s_v3_0539
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0540:
    dq s_v3_0540
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0541:
    dq s_v3_0541
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0542:
    dq s_v3_0542
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0543:
    dq s_v3_0543
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0544:
    dq s_v3_0544
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0545:
    dq s_v3_0545
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0546:
    dq s_v3_0546
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0547:
    dq s_v3_0547
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0548:
    dq s_v3_0548
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0549:
    dq s_v3_0549
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0550:
    dq s_v3_0550
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0551:
    dq s_v3_0551
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0552:
    dq s_v3_0552
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0553:
    dq s_v3_0553
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0554:
    dq s_v3_0554
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0555:
    dq s_v3_0555
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0556:
    dq s_v3_0556
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0557:
    dq s_v3_0557
    db 11, 1, 1, 2, 1
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_0558:
    dq s_v3_0558
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0559:
    dq s_v3_0559
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0560:
    dq s_v3_0560
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0561:
    dq s_v3_0561
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0562:
    dq s_v3_0562
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0563:
    dq s_v3_0563
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0564:
    dq s_v3_0564
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0565:
    dq s_v3_0565
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0566:
    dq s_v3_0566
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0567:
    dq s_v3_0567
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0568:
    dq s_v3_0568
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0569:
    dq s_v3_0569
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0570:
    dq s_v3_0570
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0571:
    dq s_v3_0571
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0572:
    dq s_v3_0572
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0573:
    dq s_v3_0573
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0574:
    dq s_v3_0574
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0575:
    dq s_v3_0575
    db 27, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0576:
    dq s_v3_0576
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0577:
    dq s_v3_0577
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0578:
    dq s_v3_0578
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0579:
    dq s_v3_0579
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0580:
    dq s_v3_0580
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0581:
    dq s_v3_0581
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0582:
    dq s_v3_0582
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0583:
    dq s_v3_0583
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0584:
    dq s_v3_0584
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0585:
    dq s_v3_0585
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0586:
    dq s_v3_0586
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0587:
    dq s_v3_0587
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0588:
    dq s_v3_0588
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0589:
    dq s_v3_0589
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0590:
    dq s_v3_0590
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0591:
    dq s_v3_0591
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0592:
    dq s_v3_0592
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0593:
    dq s_v3_0593
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0594:
    dq s_v3_0594
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0595:
    dq s_v3_0595
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0596:
    dq s_v3_0596
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0597:
    dq s_v3_0597
    db 138, 3, 5, 1, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0598:
    dq s_v3_0598
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0599:
    dq s_v3_0599
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0600:
    dq s_v3_0600
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0601:
    dq s_v3_0601
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0602:
    dq s_v3_0602
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0603:
    dq s_v3_0603
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0604:
    dq s_v3_0604
    db 11, 1, 1, 2, 1
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_0605:
    dq s_v3_0605
    db 138, 1, 9, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0606:
    dq s_v3_0606
    db 138, 1, 9, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0607:
    dq s_v3_0607
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0608:
    dq s_v3_0608
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0609:
    dq s_v3_0609
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0610:
    dq s_v3_0610
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0611:
    dq s_v3_0611
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0612:
    dq s_v3_0612
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0613:
    dq s_v3_0613
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0614:
    dq s_v3_0614
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0615:
    dq s_v3_0615
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0616:
    dq s_v3_0616
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0617:
    dq s_v3_0617
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0618:
    dq s_v3_0618
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0619:
    dq s_v3_0619
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0620:
    dq s_v3_0620
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0621:
    dq s_v3_0621
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0622:
    dq s_v3_0622
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0623:
    dq s_v3_0623
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0624:
    dq s_v3_0624
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0625:
    dq s_v3_0625
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0626:
    dq s_v3_0626
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0627:
    dq s_v3_0627
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0628:
    dq s_v3_0628
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0629:
    dq s_v3_0629
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0630:
    dq s_v3_0630
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0631:
    dq s_v3_0631
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0632:
    dq s_v3_0632
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0633:
    dq s_v3_0633
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0634:
    dq s_v3_0634
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0635:
    dq s_v3_0635
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0636:
    dq s_v3_0636
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0637:
    dq s_v3_0637
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0638:
    dq s_v3_0638
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0639:
    dq s_v3_0639
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0640:
    dq s_v3_0640
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0641:
    dq s_v3_0641
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0642:
    dq s_v3_0642
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0643:
    dq s_v3_0643
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0644:
    dq s_v3_0644
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0645:
    dq s_v3_0645
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0646:
    dq s_v3_0646
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0647:
    dq s_v3_0647
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0648:
    dq s_v3_0648
    db 138, 3, 5, 1, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0649:
    dq s_v3_0649
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0650:
    dq s_v3_0650
    db 11, 1, 1, 2, 1
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_0651:
    dq s_v3_0651
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0652:
    dq s_v3_0652
    db 138, 1, 3, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0653:
    dq s_v3_0653
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0654:
    dq s_v3_0654
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0655:
    dq s_v3_0655
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0656:
    dq s_v3_0656
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0657:
    dq s_v3_0657
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0658:
    dq s_v3_0658
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0659:
    dq s_v3_0659
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0660:
    dq s_v3_0660
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0661:
    dq s_v3_0661
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0662:
    dq s_v3_0662
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0663:
    dq s_v3_0663
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0664:
    dq s_v3_0664
    db 138, 1, 4, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0665:
    dq s_v3_0665
    db 138, 1, 3, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0666:
    dq s_v3_0666
    db 27, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0667:
    dq s_v3_0667
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0668:
    dq s_v3_0668
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0669:
    dq s_v3_0669
    db 138, 1, 1, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0670:
    dq s_v3_0670
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0671:
    dq s_v3_0671
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0672:
    dq s_v3_0672
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0673:
    dq s_v3_0673
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0674:
    dq s_v3_0674
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0675:
    dq s_v3_0675
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0676:
    dq s_v3_0676
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0677:
    dq s_v3_0677
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0678:
    dq s_v3_0678
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0679:
    dq s_v3_0679
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0680:
    dq s_v3_0680
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0681:
    dq s_v3_0681
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0682:
    dq s_v3_0682
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0683:
    dq s_v3_0683
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0684:
    dq s_v3_0684
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_0685:
    dq s_v3_0685
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0686:
    dq s_v3_0686
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0687:
    dq s_v3_0687
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0688:
    dq s_v3_0688
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0689:
    dq s_v3_0689
    db 138, 1, 1, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0690:
    dq s_v3_0690
    db 138, 1, 2, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0691:
    dq s_v3_0691
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0692:
    dq s_v3_0692
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0693:
    dq s_v3_0693
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0694:
    dq s_v3_0694
    db 11, 1, 1, 2, 1
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_0695:
    dq s_v3_0695
    db 138, 1, 9, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0696:
    dq s_v3_0696
    db 138, 1, 9, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0697:
    dq s_v3_0697
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0698:
    dq s_v3_0698
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0699:
    dq s_v3_0699
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0700:
    dq s_v3_0700
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0701:
    dq s_v3_0701
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0702:
    dq s_v3_0702
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0703:
    dq s_v3_0703
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0704:
    dq s_v3_0704
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0705:
    dq s_v3_0705
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0706:
    dq s_v3_0706
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0707:
    dq s_v3_0707
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0708:
    dq s_v3_0708
    db 138, 1, 4, 3, 9
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0709:
    dq s_v3_0709
    db 138, 1, 9, 3, 4
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0710:
    dq s_v3_0710
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0711:
    dq s_v3_0711
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0712:
    dq s_v3_0712
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0713:
    dq s_v3_0713
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0714:
    dq s_v3_0714
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0715:
    dq s_v3_0715
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0716:
    dq s_v3_0716
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0717:
    dq s_v3_0717
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0718:
    dq s_v3_0718
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0719:
    dq s_v3_0719
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0720:
    dq s_v3_0720
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0721:
    dq s_v3_0721
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0722:
    dq s_v3_0722
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0723:
    dq s_v3_0723
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0724:
    dq s_v3_0724
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0725:
    dq s_v3_0725
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0726:
    dq s_v3_0726
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0727:
    dq s_v3_0727
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0728:
    dq s_v3_0728
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0729:
    dq s_v3_0729
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0730:
    dq s_v3_0730
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0731:
    dq s_v3_0731
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0732:
    dq s_v3_0732
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0733:
    dq s_v3_0733
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0734:
    dq s_v3_0734
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0735:
    dq s_v3_0735
    db 11, 1, 3, 2, 3
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_0736:
    dq s_v3_0736
    db 11, 1, 3, 3, 3
    db 2, 3, 0, 0
    db 0, 0, 0
vex3_d_0737:
    dq s_v3_0737
    db 11, 1, 3, 3, 3
    db 2, 3, 0, 0
    db 0, 0, 0
vex3_d_0738:
    dq s_v3_0738
    db 11, 1, 9, 2, 9
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_0739:
    dq s_v3_0739
    db 11, 1, 9, 3, 9
    db 2, 9, 0, 0
    db 0, 0, 0
vex3_d_0740:
    dq s_v3_0740
    db 11, 1, 9, 3, 9
    db 2, 9, 0, 0
    db 0, 0, 0
vex3_d_0741:
    dq s_v3_0741
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0742:
    dq s_v3_0742
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0743:
    dq s_v3_0743
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0744:
    dq s_v3_0744
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0745:
    dq s_v3_0745
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0746:
    dq s_v3_0746
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0747:
    dq s_v3_0747
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0748:
    dq s_v3_0748
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0749:
    dq s_v3_0749
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0750:
    dq s_v3_0750
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0751:
    dq s_v3_0751
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0752:
    dq s_v3_0752
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0753:
    dq s_v3_0753
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0754:
    dq s_v3_0754
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0755:
    dq s_v3_0755
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0756:
    dq s_v3_0756
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0757:
    dq s_v3_0757
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0758:
    dq s_v3_0758
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0759:
    dq s_v3_0759
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0760:
    dq s_v3_0760
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0761:
    dq s_v3_0761
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0762:
    dq s_v3_0762
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0763:
    dq s_v3_0763
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0764:
    dq s_v3_0764
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0765:
    dq s_v3_0765
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0766:
    dq s_v3_0766
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0767:
    dq s_v3_0767
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0768:
    dq s_v3_0768
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0769:
    dq s_v3_0769
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0770:
    dq s_v3_0770
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0771:
    dq s_v3_0771
    db 138, 1, 1, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0772:
    dq s_v3_0772
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0773:
    dq s_v3_0773
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0774:
    dq s_v3_0774
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0775:
    dq s_v3_0775
    db 11, 3, 5, 2, 1
    db 1, 1, 0, 0
    db 0, 0, 0
vex3_d_0776:
    dq s_v3_0776
    db 11, 3, 5, 2, 1
    db 1, 1, 0, 0
    db 0, 0, 0
vex3_d_0777:
    dq s_v3_0777
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0778:
    dq s_v3_0778
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0779:
    dq s_v3_0779
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0780:
    dq s_v3_0780
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0781:
    dq s_v3_0781
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0782:
    dq s_v3_0782
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0783:
    dq s_v3_0783
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0784:
    dq s_v3_0784
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0785:
    dq s_v3_0785
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0786:
    dq s_v3_0786
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0787:
    dq s_v3_0787
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0788:
    dq s_v3_0788
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0789:
    dq s_v3_0789
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0790:
    dq s_v3_0790
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0791:
    dq s_v3_0791
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0792:
    dq s_v3_0792
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0793:
    dq s_v3_0793
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0794:
    dq s_v3_0794
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0795:
    dq s_v3_0795
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0796:
    dq s_v3_0796
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0797:
    dq s_v3_0797
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0798:
    dq s_v3_0798
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0799:
    dq s_v3_0799
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0800:
    dq s_v3_0800
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0801:
    dq s_v3_0801
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0802:
    dq s_v3_0802
    db 11, 3, 5, 2, 1
    db 1, 1, 0, 0
    db 0, 0, 0
vex3_d_0803:
    dq s_v3_0803
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0804:
    dq s_v3_0804
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0805:
    dq s_v3_0805
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0806:
    dq s_v3_0806
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0807:
    dq s_v3_0807
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0808:
    dq s_v3_0808
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0809:
    dq s_v3_0809
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0810:
    dq s_v3_0810
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0811:
    dq s_v3_0811
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0812:
    dq s_v3_0812
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0813:
    dq s_v3_0813
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0814:
    dq s_v3_0814
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0815:
    dq s_v3_0815
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0816:
    dq s_v3_0816
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0817:
    dq s_v3_0817
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0818:
    dq s_v3_0818
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0819:
    dq s_v3_0819
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0820:
    dq s_v3_0820
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0821:
    dq s_v3_0821
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0822:
    dq s_v3_0822
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0823:
    dq s_v3_0823
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0824:
    dq s_v3_0824
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0825:
    dq s_v3_0825
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0826:
    dq s_v3_0826
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0827:
    dq s_v3_0827
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0828:
    dq s_v3_0828
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0829:
    dq s_v3_0829
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0830:
    dq s_v3_0830
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0831:
    dq s_v3_0831
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0832:
    dq s_v3_0832
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0833:
    dq s_v3_0833
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0834:
    dq s_v3_0834
    db 138, 1, 1, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0835:
    dq s_v3_0835
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0836:
    dq s_v3_0836
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0837:
    dq s_v3_0837
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0838:
    dq s_v3_0838
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0839:
    dq s_v3_0839
    db 11, 1, 3, 3, 3
    db 2, 3, 0, 0
    db 0, 0, 0
vex3_d_0840:
    dq s_v3_0840
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0841:
    dq s_v3_0841
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0842:
    dq s_v3_0842
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0843:
    dq s_v3_0843
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0844:
    dq s_v3_0844
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0845:
    dq s_v3_0845
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0846:
    dq s_v3_0846
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0847:
    dq s_v3_0847
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0848:
    dq s_v3_0848
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0849:
    dq s_v3_0849
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0850:
    dq s_v3_0850
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0851:
    dq s_v3_0851
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0852:
    dq s_v3_0852
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0853:
    dq s_v3_0853
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0854:
    dq s_v3_0854
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0855:
    dq s_v3_0855
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0856:
    dq s_v3_0856
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0857:
    dq s_v3_0857
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0858:
    dq s_v3_0858
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0859:
    dq s_v3_0859
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0860:
    dq s_v3_0860
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0861:
    dq s_v3_0861
    db 138, 1, 2, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0862:
    dq s_v3_0862
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0863:
    dq s_v3_0863
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0864:
    dq s_v3_0864
    db 138, 1, 2, 3, 2
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0865:
    dq s_v3_0865
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0866:
    dq s_v3_0866
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0867:
    dq s_v3_0867
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0868:
    dq s_v3_0868
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0869:
    dq s_v3_0869
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0870:
    dq s_v3_0870
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0871:
    dq s_v3_0871
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0872:
    dq s_v3_0872
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0873:
    dq s_v3_0873
    db 138, 1, 2, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0874:
    dq s_v3_0874
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0875:
    dq s_v3_0875
    db 11, 1, 2, 2, 2
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0876:
    dq s_v3_0876
    db 11, 1, 2, 2, 2
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0877:
    dq s_v3_0877
    db 11, 3, 5, 2, 2
    db 1, 2, 0, 0
    db 0, 0, 0
vex3_d_0878:
    dq s_v3_0878
    db 11, 3, 5, 2, 2
    db 1, 2, 0, 0
    db 0, 0, 0
vex3_d_0879:
    dq s_v3_0879
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0880:
    dq s_v3_0880
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0881:
    dq s_v3_0881
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0882:
    dq s_v3_0882
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0883:
    dq s_v3_0883
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0884:
    dq s_v3_0884
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0885:
    dq s_v3_0885
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0886:
    dq s_v3_0886
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0887:
    dq s_v3_0887
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0888:
    dq s_v3_0888
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0889:
    dq s_v3_0889
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0890:
    dq s_v3_0890
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0891:
    dq s_v3_0891
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0892:
    dq s_v3_0892
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0893:
    dq s_v3_0893
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0894:
    dq s_v3_0894
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0895:
    dq s_v3_0895
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0896:
    dq s_v3_0896
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0897:
    dq s_v3_0897
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0898:
    dq s_v3_0898
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0899:
    dq s_v3_0899
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0900:
    dq s_v3_0900
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0901:
    dq s_v3_0901
    db 138, 1, 2, 3, 5
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0902:
    dq s_v3_0902
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0903:
    dq s_v3_0903
    db 138, 1, 2, 3, 1
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0904:
    dq s_v3_0904
    db 11, 1, 2, 2, 2
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0905:
    dq s_v3_0905
    db 11, 3, 5, 2, 2
    db 1, 2, 0, 0
    db 0, 0, 0
vex3_d_0906:
    dq s_v3_0906
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0907:
    dq s_v3_0907
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0908:
    dq s_v3_0908
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0909:
    dq s_v3_0909
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0910:
    dq s_v3_0910
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0911:
    dq s_v3_0911
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0912:
    dq s_v3_0912
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0913:
    dq s_v3_0913
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0914:
    dq s_v3_0914
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0915:
    dq s_v3_0915
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0916:
    dq s_v3_0916
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0917:
    dq s_v3_0917
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0918:
    dq s_v3_0918
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0919:
    dq s_v3_0919
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0920:
    dq s_v3_0920
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0921:
    dq s_v3_0921
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0922:
    dq s_v3_0922
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0923:
    dq s_v3_0923
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0924:
    dq s_v3_0924
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0925:
    dq s_v3_0925
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0926:
    dq s_v3_0926
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0927:
    dq s_v3_0927
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0928:
    dq s_v3_0928
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0929:
    dq s_v3_0929
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0930:
    dq s_v3_0930
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0931:
    dq s_v3_0931
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0932:
    dq s_v3_0932
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0933:
    dq s_v3_0933
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0934:
    dq s_v3_0934
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0935:
    dq s_v3_0935
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0936:
    dq s_v3_0936
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0937:
    dq s_v3_0937
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0938:
    dq s_v3_0938
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0939:
    dq s_v3_0939
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0940:
    dq s_v3_0940
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_0941:
    dq s_v3_0941
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0942:
    dq s_v3_0942
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0943:
    dq s_v3_0943
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0944:
    dq s_v3_0944
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0945:
    dq s_v3_0945
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0946:
    dq s_v3_0946
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0947:
    dq s_v3_0947
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0948:
    dq s_v3_0948
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0949:
    dq s_v3_0949
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0950:
    dq s_v3_0950
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0951:
    dq s_v3_0951
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0952:
    dq s_v3_0952
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0953:
    dq s_v3_0953
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0954:
    dq s_v3_0954
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0955:
    dq s_v3_0955
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0956:
    dq s_v3_0956
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0957:
    dq s_v3_0957
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0958:
    dq s_v3_0958
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0959:
    dq s_v3_0959
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0960:
    dq s_v3_0960
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0961:
    dq s_v3_0961
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0962:
    dq s_v3_0962
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0963:
    dq s_v3_0963
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0964:
    dq s_v3_0964
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0965:
    dq s_v3_0965
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0966:
    dq s_v3_0966
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0967:
    dq s_v3_0967
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0968:
    dq s_v3_0968
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0969:
    dq s_v3_0969
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0970:
    dq s_v3_0970
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0971:
    dq s_v3_0971
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0972:
    dq s_v3_0972
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0973:
    dq s_v3_0973
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0974:
    dq s_v3_0974
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0975:
    dq s_v3_0975
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0976:
    dq s_v3_0976
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0977:
    dq s_v3_0977
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0978:
    dq s_v3_0978
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0979:
    dq s_v3_0979
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0980:
    dq s_v3_0980
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0981:
    dq s_v3_0981
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_0982:
    dq s_v3_0982
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0983:
    dq s_v3_0983
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0984:
    dq s_v3_0984
    db 11, 1, 1, 2, 1
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_0985:
    dq s_v3_0985
    db 11, 3, 5, 2, 1
    db 1, 1, 0, 0
    db 0, 0, 0
vex3_d_0986:
    dq s_v3_0986
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0987:
    dq s_v3_0987
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0988:
    dq s_v3_0988
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0989:
    dq s_v3_0989
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0990:
    dq s_v3_0990
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0991:
    dq s_v3_0991
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0992:
    dq s_v3_0992
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0993:
    dq s_v3_0993
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0994:
    dq s_v3_0994
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0995:
    dq s_v3_0995
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0996:
    dq s_v3_0996
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0997:
    dq s_v3_0997
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0998:
    dq s_v3_0998
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_0999:
    dq s_v3_0999
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1000:
    dq s_v3_1000
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1001:
    dq s_v3_1001
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1002:
    dq s_v3_1002
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1003:
    dq s_v3_1003
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1004:
    dq s_v3_1004
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1005:
    dq s_v3_1005
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1006:
    dq s_v3_1006
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1007:
    dq s_v3_1007
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1008:
    dq s_v3_1008
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1009:
    dq s_v3_1009
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1010:
    dq s_v3_1010
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1011:
    dq s_v3_1011
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1012:
    dq s_v3_1012
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1013:
    dq s_v3_1013
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1014:
    dq s_v3_1014
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1015:
    dq s_v3_1015
    db 11, 1, 1, 2, 1
    db 3, 1, 0, 0
    db 0, 0, 0
vex3_d_1016:
    dq s_v3_1016
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1017:
    dq s_v3_1017
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1018:
    dq s_v3_1018
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1019:
    dq s_v3_1019
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1020:
    dq s_v3_1020
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1021:
    dq s_v3_1021
    db 11, 1, 9, 3, 9
    db 2, 9, 0, 0
    db 0, 0, 0
vex3_d_1022:
    dq s_v3_1022
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1023:
    dq s_v3_1023
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1024:
    dq s_v3_1024
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1025:
    dq s_v3_1025
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1026:
    dq s_v3_1026
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1027:
    dq s_v3_1027
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1028:
    dq s_v3_1028
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1029:
    dq s_v3_1029
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1030:
    dq s_v3_1030
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1031:
    dq s_v3_1031
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1032:
    dq s_v3_1032
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1033:
    dq s_v3_1033
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1034:
    dq s_v3_1034
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1035:
    dq s_v3_1035
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1036:
    dq s_v3_1036
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1037:
    dq s_v3_1037
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1038:
    dq s_v3_1038
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1039:
    dq s_v3_1039
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1040:
    dq s_v3_1040
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1041:
    dq s_v3_1041
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1042:
    dq s_v3_1042
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1043:
    dq s_v3_1043
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1044:
    dq s_v3_1044
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1045:
    dq s_v3_1045
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1046:
    dq s_v3_1046
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1047:
    dq s_v3_1047
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1048:
    dq s_v3_1048
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1049:
    dq s_v3_1049
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1050:
    dq s_v3_1050
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1051:
    dq s_v3_1051
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1052:
    dq s_v3_1052
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1053:
    dq s_v3_1053
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1054:
    dq s_v3_1054
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1055:
    dq s_v3_1055
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1056:
    dq s_v3_1056
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1057:
    dq s_v3_1057
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1058:
    dq s_v3_1058
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1059:
    dq s_v3_1059
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1060:
    dq s_v3_1060
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1061:
    dq s_v3_1061
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1062:
    dq s_v3_1062
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1063:
    dq s_v3_1063
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1064:
    dq s_v3_1064
    db 11, 1, 2, 2, 2
    db 3, 5, 0, 0
    db 0, 0, 0
vex3_d_1065:
    dq s_v3_1065
    db 11, 3, 5, 2, 2
    db 1, 2, 0, 0
    db 0, 0, 0
vex3_d_1066:
    dq s_v3_1066
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1067:
    dq s_v3_1067
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1068:
    dq s_v3_1068
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1069:
    dq s_v3_1069
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1070:
    dq s_v3_1070
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1071:
    dq s_v3_1071
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1072:
    dq s_v3_1072
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1073:
    dq s_v3_1073
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1074:
    dq s_v3_1074
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1075:
    dq s_v3_1075
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1076:
    dq s_v3_1076
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1077:
    dq s_v3_1077
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1078:
    dq s_v3_1078
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1079:
    dq s_v3_1079
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1080:
    dq s_v3_1080
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1081:
    dq s_v3_1081
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1082:
    dq s_v3_1082
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1083:
    dq s_v3_1083
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1084:
    dq s_v3_1084
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1085:
    dq s_v3_1085
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1086:
    dq s_v3_1086
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1087:
    dq s_v3_1087
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1088:
    dq s_v3_1088
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1089:
    dq s_v3_1089
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1090:
    dq s_v3_1090
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1091:
    dq s_v3_1091
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1092:
    dq s_v3_1092
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1093:
    dq s_v3_1093
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1094:
    dq s_v3_1094
    db 11, 1, 2, 2, 2
    db 3, 2, 0, 0
    db 0, 0, 0
vex3_d_1095:
    dq s_v3_1095
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1096:
    dq s_v3_1096
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1097:
    dq s_v3_1097
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1098:
    dq s_v3_1098
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1099:
    dq s_v3_1099
    db 72, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1100:
    dq s_v3_1100
    db 11, 1, 3, 2, 3
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_1101:
    dq s_v3_1101
    db 11, 1, 3, 3, 3
    db 2, 3, 0, 0
    db 0, 0, 0
vex3_d_1102:
    dq s_v3_1102
    db 11, 1, 9, 2, 9
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_1103:
    dq s_v3_1103
    db 11, 1, 9, 3, 9
    db 2, 9, 0, 0
    db 0, 0, 0
vex3_d_1104:
    dq s_v3_1104
    db 11, 1, 3, 2, 3
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_1105:
    dq s_v3_1105
    db 11, 1, 3, 2, 3
    db 3, 3, 0, 0
    db 0, 0, 0
vex3_d_1106:
    dq s_v3_1106
    db 11, 1, 3, 3, 3
    db 2, 3, 0, 0
    db 0, 0, 0
vex3_d_1107:
    dq s_v3_1107
    db 11, 1, 9, 2, 9
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_1108:
    dq s_v3_1108
    db 11, 1, 9, 2, 9
    db 3, 9, 0, 0
    db 0, 0, 0
vex3_d_1109:
    dq s_v3_1109
    db 11, 1, 9, 3, 9
    db 2, 9, 0, 0
    db 0, 0, 0
vex3_d_1110:
    dq s_v3_1110
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1111:
    dq s_v3_1111
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1112:
    dq s_v3_1112
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1113:
    dq s_v3_1113
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1114:
    dq s_v3_1114
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1115:
    dq s_v3_1115
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1116:
    dq s_v3_1116
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1117:
    dq s_v3_1117
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1118:
    dq s_v3_1118
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1119:
    dq s_v3_1119
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1120:
    dq s_v3_1120
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1121:
    dq s_v3_1121
    db 155, 3, 3, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1122:
    dq s_v3_1122
    db 155, 3, 5, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1123:
    dq s_v3_1123
    db 155, 3, 3, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1124:
    dq s_v3_1124
    db 155, 3, 3, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1125:
    dq s_v3_1125
    db 155, 3, 1, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1126:
    dq s_v3_1126
    db 28, 1, 1, 2, 1
    db 3, 3, 4, 8
    db 0, 0, 0
vex3_d_1127:
    dq s_v3_1127
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1128:
    dq s_v3_1128
    db 28, 1, 1, 2, 1
    db 3, 3, 4, 8
    db 0, 0, 0
vex3_d_1129:
    dq s_v3_1129
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1130:
    dq s_v3_1130
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1131:
    dq s_v3_1131
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1132:
    dq s_v3_1132
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1133:
    dq s_v3_1133
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1134:
    dq s_v3_1134
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1135:
    dq s_v3_1135
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1136:
    dq s_v3_1136
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1137:
    dq s_v3_1137
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1138:
    dq s_v3_1138
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1139:
    dq s_v3_1139
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1140:
    dq s_v3_1140
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1141:
    dq s_v3_1141
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1142:
    dq s_v3_1142
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1143:
    dq s_v3_1143
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1144:
    dq s_v3_1144
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1145:
    dq s_v3_1145
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1146:
    dq s_v3_1146
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1147:
    dq s_v3_1147
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1148:
    dq s_v3_1148
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1149:
    dq s_v3_1149
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1150:
    dq s_v3_1150
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1151:
    dq s_v3_1151
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1152:
    dq s_v3_1152
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1153:
    dq s_v3_1153
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1154:
    dq s_v3_1154
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1155:
    dq s_v3_1155
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1156:
    dq s_v3_1156
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1157:
    dq s_v3_1157
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1158:
    dq s_v3_1158
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1159:
    dq s_v3_1159
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1160:
    dq s_v3_1160
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1161:
    dq s_v3_1161
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1162:
    dq s_v3_1162
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1163:
    dq s_v3_1163
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1164:
    dq s_v3_1164
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1165:
    dq s_v3_1165
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1166:
    dq s_v3_1166
    db 155, 1, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1167:
    dq s_v3_1167
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1168:
    dq s_v3_1168
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1169:
    dq s_v3_1169
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1170:
    dq s_v3_1170
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1171:
    dq s_v3_1171
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1172:
    dq s_v3_1172
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1173:
    dq s_v3_1173
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1174:
    dq s_v3_1174
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1175:
    dq s_v3_1175
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1176:
    dq s_v3_1176
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1177:
    dq s_v3_1177
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1178:
    dq s_v3_1178
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1179:
    dq s_v3_1179
    db 28, 1, 2, 2, 2
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1180:
    dq s_v3_1180
    db 155, 3, 1, 1, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1181:
    dq s_v3_1181
    db 155, 3, 1, 1, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1182:
    dq s_v3_1182
    db 28, 1, 2, 2, 2
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1183:
    dq s_v3_1183
    db 155, 3, 1, 1, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1184:
    dq s_v3_1184
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1185:
    dq s_v3_1185
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1186:
    dq s_v3_1186
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1187:
    dq s_v3_1187
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1188:
    dq s_v3_1188
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1189:
    dq s_v3_1189
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1190:
    dq s_v3_1190
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1191:
    dq s_v3_1191
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1192:
    dq s_v3_1192
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1193:
    dq s_v3_1193
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1194:
    dq s_v3_1194
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1195:
    dq s_v3_1195
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1196:
    dq s_v3_1196
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1197:
    dq s_v3_1197
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1198:
    dq s_v3_1198
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1199:
    dq s_v3_1199
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1200:
    dq s_v3_1200
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1201:
    dq s_v3_1201
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1202:
    dq s_v3_1202
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1203:
    dq s_v3_1203
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1204:
    dq s_v3_1204
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1205:
    dq s_v3_1205
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1206:
    dq s_v3_1206
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1207:
    dq s_v3_1207
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1208:
    dq s_v3_1208
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1209:
    dq s_v3_1209
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1210:
    dq s_v3_1210
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1211:
    dq s_v3_1211
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1212:
    dq s_v3_1212
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1213:
    dq s_v3_1213
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1214:
    dq s_v3_1214
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1215:
    dq s_v3_1215
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1216:
    dq s_v3_1216
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1217:
    dq s_v3_1217
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1218:
    dq s_v3_1218
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1219:
    dq s_v3_1219
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1220:
    dq s_v3_1220
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1221:
    dq s_v3_1221
    db 155, 3, 9, 1, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1222:
    dq s_v3_1222
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1223:
    dq s_v3_1223
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1224:
    dq s_v3_1224
    db 28, 1, 1, 2, 1
    db 3, 9, 4, 8
    db 0, 0, 0
vex3_d_1225:
    dq s_v3_1225
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1226:
    dq s_v3_1226
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1227:
    dq s_v3_1227
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1228:
    dq s_v3_1228
    db 155, 1, 4, 3, 4
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1229:
    dq s_v3_1229
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1230:
    dq s_v3_1230
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1231:
    dq s_v3_1231
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1232:
    dq s_v3_1232
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1233:
    dq s_v3_1233
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1234:
    dq s_v3_1234
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1235:
    dq s_v3_1235
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1236:
    dq s_v3_1236
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1237:
    dq s_v3_1237
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1238:
    dq s_v3_1238
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1239:
    dq s_v3_1239
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1240:
    dq s_v3_1240
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1241:
    dq s_v3_1241
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1242:
    dq s_v3_1242
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1243:
    dq s_v3_1243
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1244:
    dq s_v3_1244
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1245:
    dq s_v3_1245
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1246:
    dq s_v3_1246
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1247:
    dq s_v3_1247
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1248:
    dq s_v3_1248
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1249:
    dq s_v3_1249
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1250:
    dq s_v3_1250
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1251:
    dq s_v3_1251
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1252:
    dq s_v3_1252
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1253:
    dq s_v3_1253
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1254:
    dq s_v3_1254
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1255:
    dq s_v3_1255
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1256:
    dq s_v3_1256
    db 28, 1, 1, 2, 1
    db 3, 1, 4, 8
    db 0, 0, 0
vex3_d_1257:
    dq s_v3_1257
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1258:
    dq s_v3_1258
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1259:
    dq s_v3_1259
    db 155, 1, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1260:
    dq s_v3_1260
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1261:
    dq s_v3_1261
    db 216, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1262:
    dq s_v3_1262
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1263:
    dq s_v3_1263
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1264:
    dq s_v3_1264
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1265:
    dq s_v3_1265
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1266:
    dq s_v3_1266
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1267:
    dq s_v3_1267
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1268:
    dq s_v3_1268
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1269:
    dq s_v3_1269
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1270:
    dq s_v3_1270
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1271:
    dq s_v3_1271
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1272:
    dq s_v3_1272
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1273:
    dq s_v3_1273
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1274:
    dq s_v3_1274
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1275:
    dq s_v3_1275
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1276:
    dq s_v3_1276
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1277:
    dq s_v3_1277
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1278:
    dq s_v3_1278
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1279:
    dq s_v3_1279
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1280:
    dq s_v3_1280
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1281:
    dq s_v3_1281
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1282:
    dq s_v3_1282
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1283:
    dq s_v3_1283
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1284:
    dq s_v3_1284
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1285:
    dq s_v3_1285
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1286:
    dq s_v3_1286
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1287:
    dq s_v3_1287
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1288:
    dq s_v3_1288
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1289:
    dq s_v3_1289
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1290:
    dq s_v3_1290
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1291:
    dq s_v3_1291
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1292:
    dq s_v3_1292
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1293:
    dq s_v3_1293
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1294:
    dq s_v3_1294
    db 28, 1, 2, 2, 2
    db 3, 2, 4, 8
    db 0, 0, 0
vex3_d_1295:
    dq s_v3_1295
    db 155, 1, 3, 3, 3
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1296:
    dq s_v3_1296
    db 155, 1, 9, 3, 9
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1297:
    dq s_v3_1297
    db 137, 3, 5, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1298:
    dq s_v3_1298
    db 137, 3, 5, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1299:
    dq s_v3_1299
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1300:
    dq s_v3_1300
    db 200, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1301:
    dq s_v3_1301
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1302:
    dq s_v3_1302
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1303:
    dq s_v3_1303
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1304:
    dq s_v3_1304
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1305:
    dq s_v3_1305
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1306:
    dq s_v3_1306
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1307:
    dq s_v3_1307
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1308:
    dq s_v3_1308
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1309:
    dq s_v3_1309
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1310:
    dq s_v3_1310
    db 27, 2, 1, 3, 1
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1311:
    dq s_v3_1311
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1312:
    dq s_v3_1312
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1313:
    dq s_v3_1313
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1314:
    dq s_v3_1314
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1315:
    dq s_v3_1315
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1316:
    dq s_v3_1316
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1317:
    dq s_v3_1317
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1318:
    dq s_v3_1318
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1319:
    dq s_v3_1319
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1320:
    dq s_v3_1320
    db 27, 2, 2, 3, 2
    db 4, 8, 0, 0
    db 0, 0, 0
vex3_d_1321:
    dq s_v3_1321
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1322:
    dq s_v3_1322
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1323:
    dq s_v3_1323
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1324:
    dq s_v3_1324
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1325:
    dq s_v3_1325
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1326:
    dq s_v3_1326
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1327:
    dq s_v3_1327
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1328:
    dq s_v3_1328
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1329:
    dq s_v3_1329
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1330:
    dq s_v3_1330
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1331:
    dq s_v3_1331
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1332:
    dq s_v3_1332
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1333:
    dq s_v3_1333
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1334:
    dq s_v3_1334
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1335:
    dq s_v3_1335
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1336:
    dq s_v3_1336
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1337:
    dq s_v3_1337
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1338:
    dq s_v3_1338
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1339:
    dq s_v3_1339
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1340:
    dq s_v3_1340
    db 88, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1341:
    dq s_v3_1341
    db 10, 2, 3, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1342:
    dq s_v3_1342
    db 10, 2, 3, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1343:
    dq s_v3_1343
    db 10, 2, 3, 3, 3
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1344:
    dq s_v3_1344
    db 10, 2, 9, 3, 9
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1345:
    dq s_v3_1345
    db 10, 2, 9, 3, 9
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1346:
    dq s_v3_1346
    db 10, 2, 9, 3, 9
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1347:
    dq vex3_grp_000
    db 40, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1348:
    dq vex3_grp_001
    db 40, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1349:
    dq vex3_grp_002
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1350:
    dq vex3_grp_003
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1351:
    dq vex3_grp_004
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1352:
    dq vex3_grp_005
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1353:
    dq vex3_grp_006
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1354:
    dq vex3_grp_007
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1355:
    dq vex3_grp_008
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1356:
    dq vex3_grp_009
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1357:
    dq vex3_grp_010
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1358:
    dq vex3_grp_011
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1359:
    dq vex3_grp_012
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1360:
    dq vex3_grp_013
    db 56, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1361:
    dq vex3_grp_014
    db 40, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0
vex3_d_1362:
    dq vex3_grp_015
    db 40, 0, 0, 0, 0
    db 0, 0, 0, 0
    db 0, 0, 0

align 8
vex3_grp_000:
    dq 0
    dq 0
    dq vex3_d_1297
    dq vex3_d_1298
    dq 0
    dq 0
    dq 0
    dq 0
vex3_grp_001:
    dq 0
    dq 0
    dq vex3_d_1299
    dq vex3_d_1300
    dq 0
    dq 0
    dq 0
    dq 0
vex3_grp_002:
    dq 0
    dq 0
    dq vex3_d_1301
    dq 0
    dq vex3_d_1302
    dq 0
    dq vex3_d_1303
    dq 0
vex3_grp_003:
    dq 0
    dq 0
    dq vex3_d_1304
    dq 0
    dq vex3_d_1305
    dq 0
    dq vex3_d_1306
    dq 0
vex3_grp_004:
    dq 0
    dq 0
    dq vex3_d_1307
    dq vex3_d_1308
    dq 0
    dq 0
    dq vex3_d_1309
    dq vex3_d_1310
vex3_grp_005:
    dq 0
    dq 0
    dq vex3_d_1311
    dq 0
    dq vex3_d_1312
    dq 0
    dq vex3_d_1313
    dq 0
vex3_grp_006:
    dq 0
    dq 0
    dq vex3_d_1314
    dq 0
    dq vex3_d_1315
    dq 0
    dq vex3_d_1316
    dq 0
vex3_grp_007:
    dq 0
    dq 0
    dq vex3_d_1317
    dq vex3_d_1318
    dq 0
    dq 0
    dq vex3_d_1319
    dq vex3_d_1320
vex3_grp_008:
    dq 0
    dq 0
    dq vex3_d_1321
    dq 0
    dq vex3_d_1322
    dq 0
    dq vex3_d_1323
    dq 0
vex3_grp_009:
    dq 0
    dq 0
    dq vex3_d_1324
    dq 0
    dq vex3_d_1325
    dq 0
    dq vex3_d_1326
    dq 0
vex3_grp_010:
    dq 0
    dq 0
    dq vex3_d_1327
    dq vex3_d_1328
    dq 0
    dq 0
    dq vex3_d_1329
    dq vex3_d_1330
vex3_grp_011:
    dq 0
    dq 0
    dq vex3_d_1331
    dq 0
    dq vex3_d_1332
    dq 0
    dq vex3_d_1333
    dq 0
vex3_grp_012:
    dq 0
    dq 0
    dq vex3_d_1334
    dq 0
    dq vex3_d_1335
    dq 0
    dq vex3_d_1336
    dq 0
vex3_grp_013:
    dq 0
    dq 0
    dq vex3_d_1337
    dq vex3_d_1338
    dq 0
    dq 0
    dq vex3_d_1339
    dq vex3_d_1340
vex3_grp_014:
    dq 0
    dq vex3_d_1341
    dq vex3_d_1342
    dq vex3_d_1343
    dq 0
    dq 0
    dq 0
    dq 0
vex3_grp_015:
    dq 0
    dq vex3_d_1344
    dq vex3_d_1345
    dq vex3_d_1346
    dq 0
    dq 0
    dq 0
    dq 0

align 8
vex3_idx:
    ; mm=1 pp=0 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0008, 0x0009, 0xFFFF, 0x000A, 0xFFFF, 0xFFFF, 0x000B, 0x000C
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x000D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x000E, 0x000F, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x001E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x001F, 0x0020, 0x0021, 0x0022, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0023, 0x0024, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0543, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0025, 0xFFFF, 0xFFFF, 0xFFFF, 0x0026, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=0 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0027, 0x0028, 0xFFFF, 0xFFFF, 0x0029, 0x002A, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x002B, 0x002C, 0xFFFF, 0x002D, 0xFFFF, 0xFFFF, 0x002E, 0x002F
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0030, 0x0031, 0xFFFF, 0xFFFF, 0x0032, 0x0033, 0x0034, 0xFFFF, 0xFFFF, 0x0035, 0x0036, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0037, 0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0047, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0048, 0xFFFF, 0xFFFF, 0xFFFF, 0x0049, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=0 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F, 0x0050, 0x0051, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0052, 0x0053, 0xFFFF, 0x0054, 0xFFFF, 0xFFFF, 0x0055, 0x0056
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0057, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0058, 0x0059, 0x005A, 0x005B, 0x005C, 0x005D, 0x005E, 0x005F, 0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0068, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0069, 0x006A, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x006B, 0x006C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0544, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x006D, 0xFFFF, 0xFFFF, 0xFFFF, 0x006E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=0 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x006F, 0x0070, 0xFFFF, 0xFFFF, 0x0071, 0x0072, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0073, 0x0074, 0xFFFF, 0x0075, 0xFFFF, 0xFFFF, 0x0076, 0x0077
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0078, 0x0079, 0xFFFF, 0xFFFF, 0x007A, 0x007B, 0x007C, 0xFFFF, 0xFFFF, 0x007D, 0x007E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x007F, 0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x008D, 0x008E
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x008F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0090, 0xFFFF, 0xFFFF, 0xFFFF, 0x0091, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=1 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097, 0x0098, 0x0099, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x009A, 0x009B, 0xFFFF, 0x009C, 0xFFFF, 0xFFFF, 0x009D, 0x009E
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x009F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x00A0, 0x00A1, 0xFFFF, 0xFFFF, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD
    dw 0x00AE, 0x00AF, 0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB, 0x00BC, 0x00BD
    dw 0x00BE, 0x0545, 0x0546, 0x0547, 0x00BF, 0x00C0, 0x00C1, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x00C2, 0x00C3, 0x00C4, 0x00C5
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x00C6, 0x00C7, 0x00C8, 0x00C9, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x00CA, 0x00CB, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x00CC, 0xFFFF, 0x00CD, 0x00CE, 0x00CF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x00D0, 0x00D1, 0x00D2, 0x00D3, 0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF
    dw 0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF
    dw 0xFFFF, 0x00F0, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0xFFFF
    ; mm=1 pp=1 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x00FE, 0x00FF, 0xFFFF, 0xFFFF, 0x0100, 0x0101, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0102, 0x0103, 0xFFFF, 0x0104, 0xFFFF, 0xFFFF, 0x0105, 0x0106
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0107, 0x0108, 0xFFFF, 0xFFFF, 0x0109, 0x010A, 0x010B, 0xFFFF, 0xFFFF, 0x010C, 0x010D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x010E, 0x010F, 0xFFFF, 0xFFFF, 0x0110, 0x0111, 0x0112, 0x0113, 0x0114, 0x0115, 0x0116, 0x0117, 0x0118, 0x0119, 0x011A, 0x011B
    dw 0x011C, 0x011D, 0x011E, 0x011F, 0x0120, 0x0121, 0x0122, 0x0123, 0x0124, 0x0125, 0x0126, 0x0127, 0x0128, 0x0129, 0xFFFF, 0x012A
    dw 0x012B, 0x0548, 0x0549, 0x054A, 0x012C, 0x012D, 0x012E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x012F, 0x0130, 0xFFFF, 0x0131
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0132, 0xFFFF, 0xFFFF, 0xFFFF, 0x0133, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0134, 0x0135, 0x0136, 0x0137, 0x0138, 0x0139, 0xFFFF, 0x013A, 0x013B, 0x013C, 0x013D, 0x013E, 0x013F, 0x0140, 0x0141, 0x0142
    dw 0x0143, 0x0144, 0x0145, 0x0146, 0x0147, 0x0148, 0x0149, 0x014A, 0x014B, 0x014C, 0x014D, 0x014E, 0x014F, 0x0150, 0x0151, 0x0152
    dw 0xFFFF, 0x0153, 0x0154, 0x0155, 0x0156, 0x0157, 0x0158, 0xFFFF, 0x0159, 0x015A, 0x015B, 0x015C, 0x015D, 0x015E, 0x015F, 0xFFFF
    ; mm=1 pp=1 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0160, 0x0161, 0x0162, 0x0163, 0x0164, 0x0165, 0x0166, 0x0167, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0168, 0x0169, 0xFFFF, 0x016A, 0xFFFF, 0xFFFF, 0x016B, 0x016C
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x016D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x016E, 0x016F, 0xFFFF, 0xFFFF, 0x0170, 0x0171, 0x0172, 0x0173, 0x0174, 0x0175, 0x0176, 0x0177, 0x0178, 0x0179, 0x017A, 0x017B
    dw 0x017C, 0x017D, 0x017E, 0x017F, 0x0180, 0x0181, 0x0182, 0x0183, 0x0184, 0x0185, 0x0186, 0x0187, 0x0188, 0x0189, 0x018A, 0x018B
    dw 0x018C, 0x054B, 0x054C, 0x054D, 0x018D, 0x018E, 0x018F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0190, 0x0191, 0x0192, 0x0193
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0194, 0x0195, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0196, 0x0197, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0198, 0xFFFF, 0xFFFF, 0xFFFF, 0x0199, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x019A, 0x019B, 0x019C, 0x019D, 0x019E, 0x019F, 0x01A0, 0x01A1, 0x01A2, 0x01A3, 0x01A4, 0x01A5, 0x01A6, 0x01A7, 0x01A8, 0x01A9
    dw 0x01AA, 0x01AB, 0x01AC, 0x01AD, 0x01AE, 0x01AF, 0x01B0, 0x01B1, 0x01B2, 0x01B3, 0x01B4, 0x01B5, 0x01B6, 0x01B7, 0x01B8, 0x01B9
    dw 0xFFFF, 0x01BA, 0x01BB, 0x01BC, 0x01BD, 0x01BE, 0x01BF, 0x01C0, 0x01C1, 0x01C2, 0x01C3, 0x01C4, 0x01C5, 0x01C6, 0x01C7, 0xFFFF
    ; mm=1 pp=1 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x01C8, 0x01C9, 0xFFFF, 0xFFFF, 0x01CA, 0x01CB, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x01CC, 0x01CD, 0xFFFF, 0x01CE, 0xFFFF, 0xFFFF, 0x01CF, 0x01D0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x01D1, 0x01D2, 0xFFFF, 0xFFFF, 0x01D3, 0x01D4, 0x01D5, 0xFFFF, 0xFFFF, 0x01D6, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x01D7, 0x01D8, 0xFFFF, 0xFFFF, 0x01D9, 0x01DA, 0x01DB, 0x01DC, 0x01DD, 0x01DE, 0x01DF, 0x01E0, 0x01E1, 0x01E2, 0x01E3, 0x01E4
    dw 0x01E5, 0x01E6, 0x01E7, 0x01E8, 0x01E9, 0x01EA, 0x01EB, 0x01EC, 0x01ED, 0x01EE, 0x01EF, 0x01F0, 0x01F1, 0x01F2, 0xFFFF, 0x01F3
    dw 0x01F4, 0x054E, 0x054F, 0x0550, 0x01F5, 0x01F6, 0x01F7, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x01F8, 0x01F9, 0xFFFF, 0x01FA
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x01FB, 0xFFFF, 0xFFFF, 0xFFFF, 0x01FC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x01FD, 0x01FE, 0x01FF, 0x0200, 0x0201, 0x0202, 0xFFFF, 0x0203, 0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020A, 0x020B
    dw 0x020C, 0x020D, 0x020E, 0x020F, 0x0210, 0x0211, 0x0212, 0x0213, 0x0214, 0x0215, 0x0216, 0x0217, 0x0218, 0x0219, 0x021A, 0x021B
    dw 0xFFFF, 0x021C, 0x021D, 0x021E, 0x021F, 0x0220, 0x0221, 0xFFFF, 0x0222, 0x0223, 0x0224, 0x0225, 0x0226, 0x0227, 0x0228, 0xFFFF
    ; mm=1 pp=2 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0229, 0x022A, 0x022B, 0xFFFF, 0xFFFF, 0xFFFF, 0x022C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x022D, 0xFFFF, 0x022E, 0x022F, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0230, 0x0231, 0x0232, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0233, 0x0234, 0x0235, 0x0236, 0x0237, 0x0238, 0x0239, 0x023A
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x023B
    dw 0x023C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x023D, 0x023E
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x023F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0240, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=2 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0241, 0x0242, 0x0243, 0xFFFF, 0xFFFF, 0xFFFF, 0x0244, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0245, 0xFFFF, 0x0246, 0x0247, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0248, 0x0249, 0x024A, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x024B, 0x024C, 0x024D, 0x024E, 0x024F, 0x0250, 0x0251, 0x0252
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0253
    dw 0x0254, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0255
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0256, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0257, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=2 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0258, 0x0259, 0x025A, 0xFFFF, 0xFFFF, 0xFFFF, 0x025B, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x025C, 0xFFFF, 0x025D, 0x025E, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x025F, 0x0260, 0x0261, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0262, 0x0263, 0x0264, 0x0265, 0x0266, 0x0267, 0x0268, 0x0269
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x026A
    dw 0x026B, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x026C, 0x026D
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x026E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x026F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=2 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0270, 0x0271, 0x0272, 0xFFFF, 0xFFFF, 0xFFFF, 0x0273, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0274, 0xFFFF, 0x0275, 0x0276, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x0277, 0x0278, 0x0279, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x027A, 0x027B, 0x027C, 0x027D, 0x027E, 0x027F, 0x0280, 0x0281
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0282
    dw 0x0283, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0284
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0285, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0286, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=3 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0287, 0x0288, 0x0289, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x028A, 0xFFFF, 0x028B, 0x028C, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x028D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x028E, 0x028F, 0x0290, 0xFFFF, 0x0291, 0x0292, 0x0293, 0x0294
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0295, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0296, 0x0297, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x0298, 0x0299, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x029A, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x029B, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x029C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x029D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=3 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x029E, 0x029F, 0x02A0, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02A1, 0xFFFF, 0x02A2, 0x02A3, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x02A4, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02A5, 0x02A6, 0x02A7, 0xFFFF, 0x02A8, 0x02A9, 0x02AA, 0x02AB
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02AC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02AD, 0x02AE, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02AF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02B0, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02B1, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02B2, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=3 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02B3, 0x02B4, 0x02B5, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02B6, 0xFFFF, 0x02B7, 0x02B8, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x02B9, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02BA, 0x02BB, 0x02BC, 0xFFFF, 0x02BD, 0x02BE, 0x02BF, 0x02C0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02C1, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02C2, 0x02C3, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02C4, 0x02C5, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02C6, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02C7, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02C8, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02C9, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=1 pp=3 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02CA, 0x02CB, 0x02CC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02CD, 0xFFFF, 0x02CE, 0x02CF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x02D0, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02D1, 0x02D2, 0x02D3, 0xFFFF, 0x02D4, 0x02D5, 0x02D6, 0x02D7
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02D8, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02D9, 0x02DA, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02DB, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02DC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x02DD, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x02DE, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=0 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02DF, 0x0551, 0xFFFF, 0x02E0, 0xFFFF, 0x02E1, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=0 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=0 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0x02E2, 0x0552, 0xFFFF, 0x02E3, 0xFFFF, 0x02E4, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=0 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=1 W=0 L=0
    dw 0x02E5, 0x02E6, 0x02E7, 0x02E8, 0x02E9, 0x02EA, 0x02EB, 0x02EC, 0x02ED, 0x02EE, 0x02EF, 0x02F0, 0x02F1, 0x02F2, 0x02F3, 0x02F4
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0x02F5, 0xFFFF, 0xFFFF, 0xFFFF, 0x02F6, 0x02F7, 0xFFFF, 0xFFFF, 0xFFFF, 0x02F8, 0x02F9, 0x02FA, 0xFFFF
    dw 0x02FB, 0x02FC, 0x02FD, 0x02FE, 0x02FF, 0x0300, 0xFFFF, 0xFFFF, 0x0301, 0x0302, 0x0303, 0x0304, 0x0305, 0x0306, 0x0307, 0x0308
    dw 0x0309, 0x030A, 0x030B, 0x030C, 0x030D, 0x030E, 0xFFFF, 0x030F, 0x0310, 0x0311, 0x0312, 0x0313, 0x0314, 0x0315, 0x0316, 0x0317
    dw 0x0318, 0x0319, 0xFFFF, 0xFFFF, 0xFFFF, 0x031A, 0x031B, 0x031C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x031D, 0x031E, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x031F, 0x0320, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0321, 0xFFFF, 0x0322, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0323, 0x0324, 0x0325, 0x0326, 0x0327, 0x0328, 0x0329, 0x032A, 0x032B, 0x032C
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x032D, 0x032E, 0x032F, 0x0330, 0x0331, 0x0332, 0x0333, 0x0334, 0x0335, 0x0336
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0337, 0x0338, 0x0339, 0x033A, 0x033B, 0x033C, 0x033D, 0x033E, 0x033F, 0x0340
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0341
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0342, 0x0343, 0x0344, 0x0345, 0x0346
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0347, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=1 W=0 L=1
    dw 0x0348, 0x0349, 0x034A, 0x034B, 0x034C, 0x034D, 0x034E, 0x034F, 0x0350, 0x0351, 0x0352, 0x0353, 0x0354, 0x0355, 0x0356, 0x0357
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0x0358, 0xFFFF, 0xFFFF, 0x0359, 0x035A, 0x035B, 0x035C, 0x035D, 0xFFFF, 0x035E, 0x035F, 0x0360, 0xFFFF
    dw 0x0361, 0x0362, 0x0363, 0x0364, 0x0365, 0x0366, 0xFFFF, 0xFFFF, 0x0367, 0x0368, 0x0369, 0x036A, 0x036B, 0x036C, 0x036D, 0x036E
    dw 0x036F, 0x0370, 0x0371, 0x0372, 0x0373, 0x0374, 0x0375, 0x0376, 0x0377, 0x0378, 0x0379, 0x037A, 0x037B, 0x037C, 0x037D, 0x037E
    dw 0x037F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0380, 0x0381, 0x0382, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0383, 0x0384, 0x0385, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0386, 0x0387, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0388, 0xFFFF, 0x0389, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x038A, 0x038B, 0x038C, 0x038D, 0x038E, 0x038F, 0x0390, 0x0391, 0x0392, 0x0393
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0394, 0x0395, 0x0396, 0x0397, 0x0398, 0x0399, 0x039A, 0x039B, 0x039C, 0x039D
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x039E, 0x039F, 0x03A0, 0x03A1, 0x03A2, 0x03A3, 0x03A4, 0x03A5, 0x03A6, 0x03A7
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03A8
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03A9, 0x03AA, 0x03AB, 0x03AC
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=1 W=1 L=0
    dw 0x03AD, 0x03AE, 0x03AF, 0x03B0, 0x03B1, 0x03B2, 0xFFFF, 0x03B3, 0x03B4, 0x03B5, 0x03B6, 0x03B7, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03B8, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03B9, 0x03BA, 0x03BB, 0xFFFF
    dw 0x03BC, 0x03BD, 0x03BE, 0x03BF, 0x03C0, 0x03C1, 0xFFFF, 0xFFFF, 0x03C2, 0x03C3, 0x03C4, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x03C5, 0x03C6, 0x03C7, 0x03C8, 0x03C9, 0x03CA, 0xFFFF, 0x03CB, 0x03CC, 0x03CD, 0x03CE, 0x03CF, 0x03D0, 0x03D1, 0x03D2, 0x03D3
    dw 0x03D4, 0x03D5, 0xFFFF, 0xFFFF, 0xFFFF, 0x03D6, 0xFFFF, 0x03D7, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03D8, 0xFFFF, 0x03D9, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03DA, 0x03DB, 0x03DC, 0x03DD, 0x03DE, 0x03DF, 0x03E0, 0x03E1, 0x03E2, 0x03E3
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03E4, 0x03E5, 0x03E6, 0x03E7, 0x03E8, 0x03E9, 0x03EA, 0x03EB, 0x03EC, 0x03ED
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03EE, 0x03EF, 0x03F0, 0x03F1, 0x03F2, 0x03F3, 0x03F4, 0x03F5, 0x03F6, 0x03F7
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03F8, 0x03F9, 0x03FA, 0x03FB, 0x03FC
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x03FD, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=1 W=1 L=1
    dw 0x03FE, 0x03FF, 0x0400, 0x0401, 0x0402, 0x0403, 0xFFFF, 0x0404, 0x0405, 0x0406, 0x0407, 0x0408, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0409, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x040A, 0x040B, 0x040C, 0xFFFF
    dw 0x040D, 0x040E, 0x040F, 0x0410, 0x0411, 0x0412, 0xFFFF, 0xFFFF, 0x0413, 0x0414, 0x0415, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0416, 0x0417, 0x0418, 0x0419, 0x041A, 0x041B, 0xFFFF, 0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424
    dw 0x0425, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0426, 0xFFFF, 0x0427, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0428, 0xFFFF, 0x0429, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F, 0x0430, 0x0431, 0x0432, 0x0433
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x043E, 0x043F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0448, 0x0449, 0x044A, 0x044B
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=2 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x044C, 0xFFFF, 0x044D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=2 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=2 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x044E, 0xFFFF, 0x044F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=2 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=3 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0450, 0x0451, 0x0452, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=3 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=3 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0453, 0x0454, 0x0455, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=2 pp=3 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=0 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=0 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=0 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=0 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=1 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0x0456, 0xFFFF, 0x0457, 0x0458, 0xFFFF, 0xFFFF, 0x0459, 0x045A, 0x045B, 0x045C, 0x045D, 0x045E, 0x045F, 0x0460
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0461, 0x0462, 0x0463, 0x0464, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0465, 0xFFFF, 0xFFFF
    dw 0x0466, 0x0467, 0x0468, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0469, 0x046A, 0x046B, 0x046C, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x046D, 0x046E, 0x046F, 0xFFFF, 0x0470, 0xFFFF, 0xFFFF, 0xFFFF, 0x0471, 0x0472, 0x0473, 0x0474, 0x0475, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0476, 0x0477, 0x0478, 0x0479
    dw 0x047A, 0x047B, 0x047C, 0x047D, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x047E, 0x047F, 0x0480, 0x0481, 0x0482, 0x0483, 0x0484, 0x0485
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0486, 0x0487, 0x0488, 0x0489, 0x048A, 0x048B, 0x048C, 0x048D
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x048E
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=1 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0x048F, 0xFFFF, 0x0490, 0x0491, 0x0492, 0xFFFF, 0x0493, 0x0494, 0x0495, 0x0496, 0x0497, 0x0498, 0x0499, 0x049A
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x049B, 0x049C, 0xFFFF, 0xFFFF, 0xFFFF, 0x049D, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x049E, 0x049F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x04A0, 0xFFFF, 0x04A1, 0xFFFF, 0x04A2, 0xFFFF, 0x04A3, 0xFFFF, 0x04A4, 0x04A5, 0x04A6, 0x04A7, 0x04A8, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04A9, 0x04AA, 0x04AB, 0x04AC
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04AD, 0x04AE, 0x04AF, 0x04B0, 0x04B1, 0x04B2, 0x04B3, 0x04B4
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04B5, 0x04B6, 0x04B7, 0x04B8, 0x04B9, 0x04BA, 0x04BB, 0x04BC
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=1 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04BD, 0x04BE, 0x04BF, 0x04C0, 0x04C1, 0x04C2, 0x04C3, 0x04C4
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04C5, 0x04C6, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0x04C7, 0x04C8, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x04C9, 0x04CA, 0x04CB, 0x04CC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x04CD, 0x04CE, 0x04CF, 0xFFFF, 0x04D0, 0xFFFF, 0xFFFF, 0xFFFF, 0x04D1, 0x04D2, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04D3, 0x04D4, 0x04D5, 0x04D6
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04D7, 0x04D8, 0x04D9, 0x04DA, 0x04DB, 0x04DC, 0x04DD, 0x04DE
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04DF, 0x04E0, 0x04E1, 0x04E2, 0x04E3, 0x04E4, 0x04E5, 0x04E6
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04E7, 0x04E8
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04E9
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=1 W=1 L=1
    dw 0x04EA, 0x04EB, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04EC, 0x04ED, 0x04EE, 0x04EF, 0x04F0, 0x04F1, 0x04F2, 0x04F3
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x04F4, 0xFFFF, 0x04F5, 0xFFFF, 0x04F6, 0xFFFF, 0xFFFF, 0xFFFF, 0x04F7, 0x04F8, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04F9, 0x04FA, 0x04FB, 0x04FC
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x04FD, 0x04FE, 0x04FF, 0x0500, 0x0501, 0x0502, 0x0503, 0x0504
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0505, 0x0506, 0x0507, 0x0508, 0x0509, 0x050A, 0x050B, 0x050C
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x050D, 0x050E
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=2 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=2 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=2 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=2 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=3 W=0 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x050F, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=3 W=0 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=3 W=1 L=0
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0x0510, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    ; mm=3 pp=3 W=1 L=1
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
    dw 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF
