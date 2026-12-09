# Bounded two-worker lock scheduling

The new source-attested engine identifies a narrowly specified two-thread
launcher with two shared non-reentrant locks and two balanced, straight-line
worker bodies. It enumerates up to 256 abstract schedule states and eight
actions per worker, tracking lock ownership and blocked acquisitions.
A recorded schedule is replayed before presentation. The finding must
anchor a blocked operation; the result remains a conditional schedule,
not a confirmed incident cause. No repository code or thread is executed.

362 local isolated tests passed, including 14 new concurrency tests.
An independently written exhaustive interleaving oracle agrees on all
36 pairs of balanced four-operation sequences. Unsupported dynamic calls,
nonlocal bindings, thread configurations and lock types abstain.
Race detection, general memory models, arbitrary concurrency, broader
cross-module semantics, and production release remain unqualified.
