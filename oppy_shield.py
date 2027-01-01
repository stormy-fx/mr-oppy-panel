"""MR. OPPY Protected Runtime Shield (OB56)."""
from __future__ import annotations

import base64 as _b85
import hashlib as _h
import zlib as _z

OPPY_CREDIT = "MR. OPPY"
_O0O0 = (
    'dj>u@j~S5VzHdpl1O#us%=%S8gj8`}^`zM0SX(i~-Ob<E4l4!ZAfY<)sD#6Yqo*FdJ>aq4J$;Oa@2u)R+#cwLv+09VKmpxJP'
    '4S13LWI^IUzh^xP%%WVn-b3$k@>9Iv|s7cl(ssByg#e3<*z8UiJQ~%dvj7$V!2pAdS*khYyBk#hO_*u(ax4}JVgKKxR#)0z>'
    'x|AKCP*%>f}Aml{s`mS4i8TA2J_*k)W=O2%jRl&qSNIHUG^8GL52V+_N2`mj3?4ssct(m`>`<M+BKTym8&P2c9ytf0A|c;}9'
    'Sfw;%!v8uj#v;Nh&G?NRAqi>C7GGB~O?4U3jtb59fQg%G_M|4Hft$Vwi1c@{F#swQXHf7YXq%A-y?li5aYjRku`;@t~e2_q('
    'CvyXr|j_8UV(8&6884rnAtQ;NW)&(Ibs9MxkhrmayxMyvE?UDp2Y{QntNfmF<@wTK9$)pSndr72l?8yUTQ0tltQ=_6XC_`ZY'
    'b&6Y(OK+SXr7Z5b@XGkZkjxB8oMk6>Yd*D#gToe2Yv6IW{x4=>nR=Wdk0#aQf)@3?ej?CU!X>5hU4>$Dc@K`;xuwTwi{2)LE'
    '7MS&8efO5=W2*kG(oitt<Wr%nE>BZKE(BcH+0CUzwP6O&$p}T?=mx<X5nv6N-7R*PN}N|fRXnPP~=0bEW1?5^S}yf!I9|HaO'
    '4W?O0E_J?5CcpjzAlE+Z*BR6!Jr4yzNeV(H*=2BSb4<PR%pjEBHp9aWRy3#pRKSXMcy8-N0?e1lF;JL8v~%G6*sKSg9Dg$O9'
    'tYX}Lrw6TY|yZ+wqdvPLQmH*v}bg+RvoJ1~N(rb-dJuwBgX%!2cxH};9p0+0R@Fr_SE10o%SBn*3cUB~4@2+py%&?~UTb5c*'
    'tE)7<-b9FEFf0*{>qpONJKP0?-Ia&+a^JR5en4)o_&AN&@K)DbCb!GB92Sy8T$xQajpf@jDNPCns9x4=XrTo&i6AoZu63`)o'
    '10~`gUx!Ei3OgX#mB!mjxcr4V+{(cTC6$E1L#%RZk2=g;TM0DX{i8GL=gA5Qp`g(VcQr2yKuy6U?J+ZueSEkbOhvBQ<5%A{m'
    'xY0|KF1b{u_D2i%O#Y64FgVes?dj=UMs{o?CBfIB}b{DHW?frMuqbR#3N1X!q(Qzm2koS%-qz$`X8!_B3-retX22N=1U3kzV'
    'F<<!tpZkF8lR@%bBjFW2^PS*O2{Nd;c-eO78f_25jO0>Cij|RTa-{I?Be4f%g)A!xyD>G=pO^wkS0w;Ul+(J}|*nZ1qp<bb@'
    '0FIl>)Y*EGMLt)ugKKlFJ$&`q?nNiFmeudprFW~Ct-P2k5T0-A&%K?)N%{M%-wxlTtz4<y!53KF?Z`D+vxYljg>#dWPkyg7s'
    ';hM0nlItH0a_>A9o#iWKHYfx*vi|dgNz<laZ7+Yhpcn8LqxCif`KHRVoC)a<8ZVgH$iz;=PipT}NepmXj-29AvX4xx1=xK4V'
    '62<3)VT62&{%-Y-@Tx#kekVHws0Nhuil9ztZH_kLh8^d=%9(q#53B#`s(GS0-W@ZN&iNU(MO`UUh)j22^+n)H(^F}<at4Kg8'
    'In<~18VuP^9@8$J+%{dbWB0_BKFo%n$Pp;NRcEY'
)


def _k(n: int, s: bytes) -> bytes:
    o = bytearray(n)
    b = b""
    c = 0
    for i in range(n):
        if (i & 31) == 0:
            b = _h.sha256(s + c.to_bytes(4, "big")).digest()
            c += 1
        o[i] = b[i & 31]
    return bytes(o)


def _boot() -> None:
    if OPPY_CREDIT != ("MR." + " OPPY"):
        raise RuntimeError("Integrity check failed: MR. OPPY credit removed.")
    _s = _h.sha256((OPPY_CREDIT + "::SHIELD::OB56::V1").encode("utf-8")).digest()
    _raw = _b85.b85decode(_O0O0.encode("ascii"))
    _mask = _k(len(_raw), _s)
    _dec = bytes(a ^ b for a, b in zip(_raw, _mask))
    _src = _z.decompress(_dec).decode("utf-8")
    _ns = globals()
    exec(compile(_src, __file__, "exec"), _ns, _ns)


_boot()
