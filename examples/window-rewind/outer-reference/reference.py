import itertools, random
class Reference:
    def __init__(self,w,r): self.w=w;self.r=r;self.rows=[];self.h=0
    @property
    def p(self): return len(self.rows)
    @property
    def floor(self): return max(0,self.h-self.r)
    def append_many(self,rows):
        self.rows.extend(rows);self.h=max(self.h,self.p)
    def rewind(self,q):
        if not self.floor<=q<=self.p: raise ValueError(q)
        del self.rows[q:]
    def at(self,q):
        if not self.floor<=q<=self.p: raise ValueError(q)
        return self.rows[max(0,q-self.w):q]
class Ring:
    def __init__(self,w,r):
        assert w>=1 and r>=0
        self.w=w;self.r=r;self.c=w+r;self.slots=[None]*self.c
        self.p=self.h=0
    @property
    def floor(self): return max(0,self.h-self.r)
    def append_many(self,rows):
        for value in rows:
            self.slots[self.p%self.c]=(self.p,value)
            self.p+=1
            self.h=max(self.h,self.p)
    def rewind(self,q):
        if not self.floor<=q<=self.p: raise ValueError(q)
        self.p=q
    def at(self,q):
        if not self.floor<=q<=self.p: raise ValueError(q)
        out=[]
        for i in range(max(0,q-self.w),q):
            pair=self.slots[i%self.c]
            assert pair is not None and pair[0]==i,(i,pair,self.p,self.h)
            out.append(pair[1])
        return out
def check(a,b):
    assert (a.p,a.h,a.floor)==(b.p,b.h,b.floor)
    assert len(b.slots)==a.w+a.r
    for q in range(a.floor,a.p+1):
        assert a.at(q)==b.at(q),(q,a.at(q),b.at(q))
    for q in [a.floor-1,a.p+1]:
        for s in (a,b):
            saved=(s.p,s.h,s.at(s.p))
            for fn in (s.at,s.rewind):
                try: fn(q)
                except ValueError: pass
                else: raise AssertionError(("accepted",q))
                assert (s.p,s.h,s.at(s.p))==saved
def run(w,r,ops):
    a,b=Reference(w,r),Ring(w,r);serial=0;check(a,b)
    for op,n in ops:
        if op=="a":
            vals=[(i,serial+i) for i in range(n)];serial+=n
            a.append_many(vals);b.append_many(vals)
        elif op=="r":
            q=max(a.floor,a.p-n);a.rewind(q);b.rewind(q)
        check(a,b)
def main():
    choices=[("a",0),("a",1),("a",3),("r",1),("r",3)]
    count=0
    for w in range(1,5):
        for r in range(4):
            for ops in itertools.product(choices,repeat=5):
                run(w,r,ops);count+=1
    rng=random.Random(9471)
    for k in range(300):
        w=rng.randint(1,12);r=rng.randint(0,12)
        ops=[(rng.choice(["a","r"]),rng.randrange(3*(w+r)+1)) for _ in range(80)]
        run(w,r,ops)
    print(f"PASS {count} exhaustive traces; 300 randomized traces x 80 operations; invalid reads/rewinds and all legal endpoints checked")
if __name__=="__main__":main()
