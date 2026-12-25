"""Reference model of the hybrid KEM (X25519 + ML-KEM-768) for RTL verification.
NOT constant time, NOT for production use. Two combiners: X-Wing and TLS X25519MLKEM768.
Every multiplier result passes through FAULT.hook so that single faults can be injected."""
import hashlib
P25519=2**255-19; A24=121665; Q=3329; N=256; K=3; DU,DV=10,4
class Fault:
    """target: 'x25519' or 'mlkem'; index: which multiplication; mask: bits flipped in its result."""
    def __init__(s): s.reset()
    def reset(s,target=None,index=-1,mask=0):
        s.target=target; s.index=index; s.mask=mask; s.count={'x25519':0,'mlkem':0}
    def hook(s,unit,v,mod):
        c=s.count[unit]; s.count[unit]=c+1
        return ((v^s.mask)%mod) if (s.target==unit and c==s.index) else v
FAULT=Fault()
class FaultDetected(Exception): pass
# ---------------- X25519 ----------------
def fmul(a,b): return FAULT.hook('x25519',a*b%P25519,P25519)
def finv(z):
    r=1; e=P25519-2
    for i in range(254,-1,-1):
        r=fmul(r,r)
        if e>>i&1: r=fmul(r,z)
    return r
def clamp(k):
    b=bytearray(k); b[0]&=248; b[31]&=127; b[31]|=64
    return int.from_bytes(b,'little')
def ladder_ok(x1,X2,Z2,X3,Z3):
    """x-only coherence: (X3:Z3)-(X2:Z2)=+-(x1:1). Holds on the curve and on its twist."""
    p=P25519; m=lambda a,b:a*b%p; A=486662
    if (X2==0 and Z2==0) or (X3==0 and Z3==0): return False
    # x1 and x(sum) are roots of D*X^2-2*B*X+C, applied to Q=(X2:Z2) and R=(X3:Z3); x(R-Q)=x1
    xx=m(X2,X3); zz=m(Z2,Z3); xz=m(X2,Z3); zx=m(Z2,X3)
    D=m(xz-zx,xz-zx); C=m(xx-zz,xx-zz); B=(m(xz+zx,xx+zz)+2*A*m(xx,zz))%p
    return (m(m(D,x1),x1)-2*m(B,x1)+C)%p==0
def x25519(k,u,check=False,skip_bit=None):
    x1=(int.from_bytes(u,'little')&((1<<255)-1))%P25519; s=clamp(k); p=P25519
    X2,Z2,X3,Z3=1,0,x1,1; swap=0; used=0
    for t in range(254,-1,-1):
        b=s>>t&1
        if t==skip_bit: b^=1
        used=used<<1|b; swap^=b
        if swap: X2,X3,Z2,Z3=X3,X2,Z3,Z2
        swap=b
        a=(X2+Z2)%p; c=(X2-Z2)%p; aa=fmul(a,a); bb=fmul(c,c); e=(aa-bb)%p
        da=fmul((X3-Z3)%p,a); cb=fmul((X3+Z3)%p,c)
        X3=fmul((da+cb)%p,(da+cb)%p); Z3=fmul(x1,fmul((da-cb)%p,(da-cb)%p))
        X2=fmul(aa,bb); Z2=fmul(e,(aa+fmul(A24,e))%p)
    if swap: X2,X3,Z2,Z3=X3,X2,Z3,Z2
    # u=0 is public and degenerate, so the coherence test is skipped for it
    if check and (used!=s or (x1!=0 and not ladder_ok(x1,X2,Z2,X3,Z3))): raise FaultDetected('ladder')
    zi=finv(Z2)
    if check and Z2 and zi*Z2%p!=1: raise FaultDetected('inverse')
    out=fmul(X2,zi)
    if check and out*Z2%p!=X2 and Z2: raise FaultDetected('affine')
    return out.to_bytes(32,'little')
BASE=(9).to_bytes(32,'little')
# ---------------- ML-KEM-768 (FIPS 203) ----------------
br=lambda i:int(f'{i:07b}'[::-1],2)
ZET=[pow(17,br(i),Q) for i in range(128)]; GAM=[pow(17,2*br(i)+1,Q) for i in range(128)]
qm=lambda a,b:FAULT.hook('mlkem',a*b%Q,Q)
def ntt(f):
    f=f[:]; i=1; l=128
    while l>=2:
        for s in range(0,256,2*l):
            z=ZET[i]; i+=1
            for j in range(s,s+l):
                t=qm(z,f[j+l]); f[j+l]=(f[j]-t)%Q; f[j]=(f[j]+t)%Q
        l//=2
    return f
def intt(f):
    f=f[:]; i=127; l=2
    while l<=128:
        for s in range(0,256,2*l):
            z=ZET[i]; i-=1
            for j in range(s,s+l):
                t=f[j]; f[j]=(t+f[j+l])%Q; f[j+l]=qm(z,(f[j+l]-t)%Q)
        l*=2
    return [x*3303%Q for x in f]
def bmul(a,b):
    r=[0]*256
    for i in range(128):
        a0,a1,b0,b1=a[2*i],a[2*i+1],b[2*i],b[2*i+1]
        r[2*i]=(qm(a0,b0)+qm(qm(a1,b1),GAM[i]))%Q; r[2*i+1]=(qm(a0,b1)+qm(a1,b0))%Q
    return r
add=lambda a,b:[(x+y)%Q for x,y in zip(a,b)]
sub=lambda a,b:[(x-y)%Q for x,y in zip(a,b)]
def dot(u,v):
    r=[0]*256
    for a,b in zip(u,v): r=add(r,bmul(a,b))
    return r
def enc(f,d):
    v=0
    for i,x in enumerate(f): v|=x<<(d*i)
    return v.to_bytes(32*d,'little')
def dec(b,d):
    v=int.from_bytes(b,'little'); m=(1<<d)-1
    return [v>>(d*i)&m for i in range(256)]
comp=lambda f,d:[((x<<d)+Q//2)//Q&((1<<d)-1) for x in f]
deco=lambda f,d:[(x*Q+(1<<(d-1)))>>d for x in f]
H=lambda b:hashlib.sha3_256(b).digest()
G=lambda b:hashlib.sha3_512(b).digest()
J=lambda b:hashlib.shake_256(b).digest(32)
def sample_ntt(b):
    s=hashlib.shake_128(b).digest(1344); r=[]; i=0
    while len(r)<256:
        d1=s[i]+256*(s[i+1]%16); d2=s[i+1]//16+16*s[i+2]; i+=3
        if d1<Q: r.append(d1)
        if d2<Q and len(r)<256: r.append(d2)
    return r
def cbd(seed,n):
    v=int.from_bytes(hashlib.shake_256(seed+bytes([n])).digest(128),'little'); r=[]
    for i in range(256):
        t=v>>4*i&15; r.append(((t&1)+(t>>1&1)-(t>>2&1)-(t>>3&1))%Q)
    return r
def matrix(rho): return [[sample_ntt(rho+bytes([j,i])) for j in range(K)] for i in range(K)]
def mlkem_keygen(d,z):
    g=G(d+bytes([K])); rho,sg=g[:32],g[32:]; A=matrix(rho)
    s=[ntt(cbd(sg,i)) for i in range(K)]; e=[ntt(cbd(sg,K+i)) for i in range(K)]
    t=[add(dot(A[i],s),e[i]) for i in range(K)]
    ek=b''.join(enc(x,12) for x in t)+rho; dk=b''.join(enc(x,12) for x in s)
    return ek,dk+ek+H(ek)+z
def pke_enc(ek,m,r):
    t=[[x%Q for x in dec(ek[384*i:384*i+384],12)] for i in range(K)]; A=matrix(ek[384*K:])
    y=[ntt(cbd(r,i)) for i in range(K)]
    u=[add(intt(dot([A[j][i] for j in range(K)],y)),cbd(r,K+i)) for i in range(K)]
    v=add(add(intt(dot(t,y)),cbd(r,2*K)),deco(dec(m,1),1))
    return b''.join(enc(comp(x,DU),DU) for x in u)+enc(comp(v,DV),DV)
def mlkem_encaps(ek,m):
    g=G(m+H(ek)); return g[:32],pke_enc(ek,m,g[32:])
def mlkem_decaps(dk,c):
    s=[dec(dk[384*i:384*i+384],12) for i in range(K)]; ek=dk[384*K:768*K+32]; h=dk[768*K+32:768*K+64]; z=dk[768*K+64:]
    u=[deco(dec(c[320*i:320*i+320],DU),DU) for i in range(K)]; v=deco(dec(c[960:],DV),DV)
    w=sub(v,intt(dot(s,[ntt(x) for x in u]))); m=enc(comp(w,1),1)
    g=G(m+h); return g[:32] if pke_enc(ek,m,g[32:])==c else J(z+c)
# ---------------- hybrids ----------------
LABEL=b'\\.//^\\'
def xwing_combine(ssM,ssX,ctX,pkX): return hashlib.sha3_256(ssM+ssX+ctX+pkX+LABEL).digest()
def xwing_expand(sk):
    e=hashlib.shake_256(sk).digest(96); ek,dk=mlkem_keygen(e[:32],e[32:64]); return ek,dk,e[64:],x25519(e[64:],BASE)
def xwing_keygen(sk):
    ek,_,_,pkX=xwing_expand(sk); return ek+pkX
def _twice(f,*a):
    r=f(*a); 
    if f(*a)!=r: raise FaultDetected('mlkem')
    return r
def xwing_encaps(pk,eseed,check=False):
    m,ekX=eseed[:32],eseed[32:]; pkX=pk[1184:]
    ctX=x25519(ekX,BASE,check); ssX=x25519(ekX,pkX,check)
    ssM,ctM=(_twice if check else lambda f,*a:f(*a))(mlkem_encaps,pk[:1184],m)
    return xwing_combine(ssM,ssX,ctX,pkX),ctM+ctX
def xwing_decaps(keys,ct,check=False):
    ek,dk,skX,pkX=keys; ctM,ctX=ct[:1088],ct[1088:]
    ssX=x25519(skX,ctX,check)
    ssM=(_twice if check else lambda f,*a:f(*a))(mlkem_decaps,dk,ctM)
    return xwing_combine(ssM,ssX,ctX,pkX)
def tls_server(share,m,skX,check=False):
    """RFC 10024 X25519MLKEM768 order: client share = ek||x25519; secret = ssM||ssX."""
    ek,cX=share[:1184],share[1184:]
    ssM,ctM=(_twice if check else lambda f,*a:f(*a))(mlkem_encaps,ek,m)
    ssX=x25519(skX,cX,check)
    if ssX==bytes(32): raise ValueError('all-zero X25519 secret')
    return ssM+ssX, ctM+x25519(skX,BASE,check)
