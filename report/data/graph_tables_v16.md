Applications with a whole-environment graph: 358

| Measure | Min | Median | Mean | P90 | Max | Total |
|---|---:|---:|---:|---:|---:|---:|
| Installed packages | 3 | 81 | 94 | 170 | 375 | 33,577 |
| Entry points | 1 | 64 | 116 | 253 | 928 | 41,523 |
| Application nodes | 25 | 324 | 659 | 1,629 | 9,515 | 236,039 |
| Application edges | 70 | 827 | 1,968 | 4,938 | 30,617 | 704,482 |
| Nodes, whole environment | 1,000 | 44,209 | 62,809 | 135,258 | 441,523 | 22,485,526 |
| Edges, whole environment | 2,355 | 101,457 | 156,337 | 375,505 | 1,221,125 | 55,968,645 |
| Statically confirmed edges | 1,358 | 70,180 | 105,132 | 246,891 | 753,130 | 37,637,282 |
| Unresolved call sites | 2,616 | 138,924 | 237,987 | 630,650 | 1,894,343 | 85,199,188 |
| Queries | 1 | 2 | 3.5 | 9 | 33 | 1,270 |
| CVEs | 1 | 2 | 3.5 | 9 | 33 | 1,270 |
| Vulnerable packages | 1 | 1 | 1.4 | 2 | 9 | 496 |
| Reachable queries | 0 | 0 | 1.3 | 4 | 23 | 480 |

| Framework | Apps | Median packages | Median nodes | Median edges | Median CVEs | Queries |
|---|---:|---:|---:|---:|---:|---:|
| fastapi | 120 | 88 | 57,488 | 128,322 | 1 | 413 |
| django | 110 | 76 | 44,962 | 95,874 | 1 | 329 |
| mcp | 62 | 82 | 32,454 | 74,886 | 3 | 295 |
| flask | 51 | 62 | 31,492 | 69,577 | 1 | 151 |
| other | 15 | 74 | 43,445 | 90,893 | 2 | 82 |

Spearman correlation with CVEs per application:
- installed packages: rho = 0.00
- nodes: rho = -0.05
- edges: rho = -0.05
- application nodes: rho = -0.06

Edges per node: median 2.21; application share of nodes: median 0.7%
