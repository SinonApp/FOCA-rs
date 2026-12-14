# Project risk score

The overview, the reports and the alerts show one risk score from 0 to 100 per project (or per
report selection). It is computed the same way in the core (`foca_analysis::findings::risk`), the
engine (`rules::risk_score`) and the UI (`FOCA_RULES.riskScore` in `ui/js/sel.js`).

## Counted findings

Every finding counts except false positives, fixed findings and findings tagged `out_of_scope`
(environment context, for example Shodan data of a host outside the scope). Info findings weigh 0.
A severity you set by hand is used as is: calibration caps and re-analysis do not change it.

## Formula

1. Base weight by severity: critical `0.25`, high `0.12`, medium `0.05`, low `0.02`, info `0`.
2. Effective weight scales the base weight by **confidence** (`confirmed: 1.0`, `likely: 0.6`,
   `heuristic: 0.25`) and **attack surface** (`server` / `document` / `dns` / `cloud`: `1.0`,
   `workstation`: `0.25`): `w = sev_weight × confidence_multiplier × surface_multiplier`.
3. Within one category (documents, people, software, web, TLS, DNS, mail, cloud, hosts) findings are
   ordered strongest first, and the k-th finding counts `w / k` unless it is a **perimeter critical**
   (`severity == critical`, `surface != workstation`, `confidence != heuristic`), which always
   counts in full.
4. `score = round(100 × (1 − Π(1 − wᵢ)))`.
5. Caps:
   - if every counted finding is workstation-only or heuristic, the score is at most **49**;
   - without a perimeter critical finding the score is at most **89**;
   - when, moreover, every counted finding is document or metadata exposure (categories
     documents, people and software, except software seen on the site or as a server-side
     generator), the score is at most **75**. Leaked metadata alone never reads as 100/100.

## Levels

| Score | Level |
|---|---|
| 90 and more, with a critical finding | Critical |
| 70 and more | High |
| 40 and more | Medium |
| below 40 | Low |

No score ("no data") until a scan has finished the Analysis stage or documents were analysed.

## Example

A site with 39 high, 56 medium, 59 low and 191 info findings, all from documents
and their metadata, scored 100 with the old product formula. With the dampening per category it
scores 72 (High), and more findings of the same kinds stop at the exposure cap of 75.
