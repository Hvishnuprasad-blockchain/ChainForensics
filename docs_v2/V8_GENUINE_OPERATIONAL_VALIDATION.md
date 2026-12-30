# Future V8 qualification gate for genuine operational incidents

**DEFERRED — GENUINE OPERATIONAL VALIDATION NOT COMPLETED**

The owner amended the January 10, 2027 milestone to use controlled experimental validation. The original requirement, **distribution analysis on genuine incident data**, remains open as a separate qualification gate. The controlled results cannot establish operational distributions, detector calibration, production precision or recall, or deployment readiness. [Original acceptance proposal](V8_ARCHITECTURE_PROPOSAL.md) · [Amended milestone](V8_GATE_REPORT.md)

## Entry criteria

- Obtain owner authorization for a read-only genuine operational cohort. Record the responsible publisher or operator, license or access terms, observation dates, collection scope, clocks, provenance and allowed transformations. Preserve the frozen detector's ordered features and their units, extraction method and model artifacts. Seek separate approval for a different detector architecture and its validation before using it.
- Preregister the population, sampling window, inclusion and exclusion rules, coverage gaps and minimum evidence needed for each class. Document stable cohort-scoped pseudonyms, retained ordering, deduplication criteria and access controls before grouping incidents. Treat unknown or missing observations as unresolved.
- Use independently corroborated incident evidence and blinded reviewers with a defined disagreement protocol. Separate related incidents by time, deployment and source across training, calibration and held-out evaluation when model fitting is required. Derive ThreatScore confidence from the validated detector and approved calibration. Ground-truth annotations supply the independent evaluation target.

## Evidence and exit criteria

- Publish collection provenance, licensing, dates, exclusions, anonymization and deduplication methods, sample sizes, class counts, observation missingness, score and threat-level distributions, uncertainty and abstention counts. Document limitations on recurrence, campaign relationships, representativeness and calibration transfer. Keep fixture and simulation results distinguishable in all aggregate outputs.
- Preserve restricted input manifests, extractor and model identifiers, signed adjudication records and exact candidate identity. If inputs or implementation change, repeat affected technical checks and hosted qualification, with identical-input comparison for any reused receipts.
- Require owner review of the genuine distribution evidence before closing this gate. Require separate production enrollment approval for activation. The deployment approval covers authority and signer scope, credential validity and rotation, issuer independence, revocation and a pinned registry destination.

CTU Hornet remains a feasibility lead for the older published `conn`/`ssh` pairs. Independent authentication evidence for the paired periods is unverified. Twente remains an operational SSH lead with separate host records documented in the paper, pending file access and reuse rights. Neither substitutes for the missing qualified cohort. [Dataset evidence and sampling proposal](V8_FINAL_DATASET_FEASIBILITY.md)
