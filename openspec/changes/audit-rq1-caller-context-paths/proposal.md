# Audit caller-context callsites on RQ1 paths

Trace the 89 callsites with multiple finite target sets to the frozen RQ1 VF queries. Establish which callsites produced traversable edges, which edges can reach a query target, and which positive predictions retain an alternative path. Check the wider set of 10,908 changed callsites for comparison. The diagnostic concerns the saved 810-query replay and does not issue reachability proofs.
