# Final recorded results

Recorded by Jomana on 2026-12-01. Seed 42, max suppression 5%.
These are the official numbers for the report, slides and demo. Screenshots (14) are in the team's shared folder `results-2026-12-01`.

How to read the columns:
- **Exact re-ID**: attacker links a register name to a record whose quasi-identifiers are unique in both files, and is right.
- **Expected re-ID**: attacker picks a random record from the matching group (chance 1 / group size).
- **Max risk**: 1 / smallest group.
- **Homogeneity**: people whose whole group has one sensitive value.
- **Inference**: attacker guesses the group's majority sensitive value; baseline = always guessing the overall majority.
- **Max distance**: largest distance between a group's sensitive-value mix and the whole table's (what t-closeness limits).

## UCI Adult

Cleaned rows: 47,985 (raw 48,842) · Released: 23,992 · Register: 28,791 · In both: 19,194 · Unique QI combinations: 18.1% · Majority-class accuracy: 75.4% · Lattice: 1,440 nodes

Quasi-identifiers: age, sex, race, marital-status, education, native-country · Sensitive: income

| Setting | Exact re-ID % | Expected re-ID % | Max risk % | Homogeneity % | Inference % (baseline) | Accuracy % | Query error pp | Info loss % | Suppressed % | Groups / smallest | Max distance |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Masked only | 12.64 | 22.32 | 100.00 | 39.75 | 86.4 (75.8) | 82.2 | 0.00 | 0.0 | 0.0 | 6,694 / 1 | 0.76 |
| k = 5 | 0.00 | 1.29 | 20.00 | 8.81 | 82.5 (75.8) | 82.3 | 1.39 | 6.8 | 4.2 | 389 / 5 | 0.76 |
| k = 5, l = 2 | 0.00 | 0.48 | 20.00 | 0.00 | 78.2 (75.8) | 77.5 | 2.71 | 21.8 | 4.2 | 146 / 5 | 0.39 |
| k = 5, l = 2, t = 0.3 | 0.00 | 0.22 | 20.00 | 0.00 | 75.8 (75.8) | 75.4 | 3.33 | 33.7 | 3.0 | 67 / 5 | 0.28 |

Masked only: 3,033 of 3,098 exact claims correct (precision 97.9%).

Generalisation chosen:
- k = 5 (node 62 of 1,440): age 20-year bands · education 6 groups · marital-status exact · native-country US / Non-US · race exact · sex exact
- k = 5, l = 2 (node 299): age 10-year bands · education `*` · marital-status exact · native-country US / Non-US · race White / Non-White · sex exact
- k = 5, l = 2, t = 0.3 (node 585): age `*` · education `*` · marital-status exact · native-country world region · race exact · sex exact

### Sweep (l = 1, t = off)

| k | Exact % | Expected % | Max risk % | Homogeneity % | Inference % | Accuracy % | Query error pp | Info loss % | Suppressed % | Rows |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 12.64 | 22.32 | 100.0 | 39.75 | 86.4 | 82.2 | 0.00 | 0.0 | 0.0 | 23,992 |
| 2 | 0.00 | 3.95 | 50.0 | 14.43 | 83.0 | 82.4 | 0.76 | 2.4 | 4.9 | 22,806 |
| 5 | 0.00 | 1.29 | 20.0 | 8.81 | 82.5 | 82.3 | 1.39 | 6.8 | 4.2 | 22,975 |
| 10 | 0.00 | 0.71 | 10.0 | 6.27 | 82.2 | 82.2 | 1.69 | 12.3 | 3.6 | 23,126 |
| 20 | 0.00 | 0.37 | 5.0 | 3.84 | 80.9 | 80.5 | 2.57 | 14.9 | 5.0 | 22,795 |
| 50 | 0.00 | 0.15 | 2.0 | 0.49 | 80.6 | 80.4 | 3.22 | 27.5 | 4.2 | 22,990 |

## UCI Bank Marketing

Cleaned rows: 45,211 (raw 45,211, no missing values) · Released: 22,606 · Register: 27,127 · In both: 18,085 · Unique QI combinations: 4.6% · Majority-class accuracy: 83.2% · Lattice: 135 nodes

Quasi-identifiers: age, job, marital, education · Sensitive: loan (has a personal loan)

| Setting | Exact re-ID % | Expected re-ID % | Max risk % | Homogeneity % | Inference % (baseline) | Accuracy % | Query error pp | Info loss % | Suppressed % | Groups / smallest | Max distance |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Masked only | 2.65 | 10.51 | 100.00 | 15.96 | 84.6 (83.8) | 83.2 | 0.00 | 0.0 | 0.0 | 2,980 / 1 | 0.84 |
| k = 5 | 0.00 | 1.80 | 20.00 | 4.69 | 83.9 (83.8) | 83.2 | 0.45 | 1.4 | 3.9 | 505 / 5 | 0.55 |
| k = 5, l = 2 | 0.00 | 0.63 | 20.00 | 0.00 | 83.8 (83.8) | 83.2 | 0.73 | 6.6 | 3.9 | 177 / 5 | 0.51 |
| k = 5, l = 2, t = 0.3 | 0.00 | 0.62 | 20.00 | 0.00 | 83.8 (83.8) | 83.2 | 0.71 | 6.6 | 4.1 | 175 / 5 | 0.27 |

Masked only: 598 of 637 exact claims correct (precision 93.9%).

Generalisation chosen:
- k = 5 (node 2 of 135): age 5-year bands · education exact · job exact · marital exact
- k = 5, l = 2 (node 7): age 20-year bands · education exact · job exact · marital exact
- k = 5, l = 2, t = 0.3 (node 7, same node; t is met by suppressing 0.2% more records): age 20-year bands · education exact · job exact · marital exact

Note: on Bank, classifier accuracy is 83.2% in every setting, equal to the majority-class accuracy, even on the masked-only data. The quasi-identifiers do not predict `loan`, so the model always guesses "no". Accuracy is therefore not a useful utility measure for Bank; use query error and information loss instead.

### Sweep (l = 1, t = off)

| k | Exact % | Expected % | Max risk % | Homogeneity % | Inference % | Accuracy % | Query error pp | Info loss % | Suppressed % | Rows |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2.65 | 10.51 | 100.0 | 15.96 | 84.6 | 83.2 | 0.00 | 0.0 | 0.0 | 22,606 |
| 2 | 0.00 | 6.90 | 50.0 | 12.35 | 84.1 | 83.2 | 0.22 | 0.0 | 4.6 | 21,565 |
| 5 | 0.00 | 1.80 | 20.0 | 4.69 | 83.9 | 83.2 | 0.45 | 1.4 | 3.9 | 21,720 |
| 10 | 0.00 | 0.89 | 10.0 | 2.07 | 83.8 | 83.2 | 0.51 | 3.1 | 4.9 | 21,508 |
| 20 | 0.00 | 0.34 | 5.0 | 0.88 | 83.8 | 83.2 | 1.44 | 10.2 | 4.1 | 21,688 |
| 50 | 0.00 | 0.16 | 2.0 | 0.26 | 83.8 | 83.2 | 1.73 | 18.6 | 3.3 | 21,860 |
