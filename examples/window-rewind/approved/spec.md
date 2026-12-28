# Independent synthetic exercise: bounded rewind window

Provenance: independently authored mathematical example; synthetic integer payloads; no existing project implementation, documentation, repository data, or external source consulted. This is an educational design review, not a reported defect in any real system.

## Contract
A single writer starts with cursor p=0, historic high-water mark H=0, fixed window W>=1 and rewind distance R>=0. Positions are zero-based. H is monotone, and F=max(0,H-R). A rewind(q) is allowed iff F<=q<=p, then discards the logical suffix [q,p) and sets p=q without lowering H. Append(values) appends an ordered finite random-access batch of arbitrary opaque integer payloads; each append stores the payload at current p, increments p and sets H=max(H,p). Empty batches are legal. After rewinding, appends can replace abandoned positions with different values. No concurrent observers or intermediate batch states, callback effects, allocation failures, infinite streams or persistent snapshots are considered; queries are synchronous.
A read(q), iff F<=q<=p, returns the ordered values at positions [max(0,q-W),q). Invalid rewind/read fails without changing state. Return this exact sequence, including duplicates. No access is required for any position below max(0,F-W). No assumptions about compressibility or replay sources.

## Reference and baseline pseudocode
Reference: full current-branch list of values; append extends list; rewind truncates list; read slices list; preserve H across rewind. The baseline ring allocates C=W+R slots with (position, payload) entries:
  append(values):
    for v in values:
      slots[p mod C] = (p,v)
      p = p+1
      H = max(H,p)
  rewind(q):
    require F<=q<=p
    p=q
  read(q):
    require F<=q<=p
    for i from max(0,q-W) inclusive to q exclusive:
      require slots[i mod C].position == i
      emit slots[i mod C].payload
The lower bound of the interval needed for all legal reads is L=max(0,F-W); its union ends at p. When H=p>=W+R, all W+R values are needed across legal reads, so a fixed-size array of fewer than W+R arbitrary payload slots cannot always suffice without recovery/encoding assumptions. Is this capacity sufficient and necessary under this contract? Independently check the proof, invariants and counterexamples if the assumptions change.

## Analysis objectives
1. Confirm or refute the baseline invariant after append, wrap and rewind/resume, including tags.
2. Derive a faster algorithm for append(values) on a long finite random-access batch: can the writes for a prefix that cannot be read at any legal endpoint in the final state be skipped? Give mathematical index bounds, asymptotic physical slot-write cost, clear pseudocode, and a proof or counterexample.
3. Supply small discriminating synthetic examples/test properties for the optimized algorithm. Discuss what changes if batch observation, failing/impure payload accesses, streaming input, concurrent readers, or different rewind policy become necessary. Do not fetch external sources. Do not claim benchmark results without actual measurement.

## Known checks
For W=3,R=2, after appending [0,1,2,3,4,5,6,7], p=H=8,F=6 and read(6)=[3,4,5], read(8)=[5,6,7]. Rewind(6) then append([100]) gives p=7,H=8,F=6, read(7)=[4,5,100]. Rewind(5) must fail.
Python property tests below compare a full reference with the baseline ring after every operation, including all legal endpoints and invalid reads/rewinds. Executed successfully in Python 3.12.16: 50,000 exhaustive short operation traces + 300 randomized traces of 80 operations each. No runtime benchmark beyond correctness checks.

