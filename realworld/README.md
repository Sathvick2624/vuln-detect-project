# Real-world evaluation (version 4)

* `SPLIT.md` – which projects were used to build the detector (development) and which only to test it (held-out),
  including an honest note about one change made during the work.
* `results_v3.json`, `results_v4.json` – full per-file / per-endpoint results; `summary.txt` – the table side by side.
* `evaluate.py`, `summarize.py` – the scripts that produced them (written for Linux paths under /home/claude/rw;
  change `RW`, `APPS` and `PY` at the top to rerun).
* `fetch_fixes.py`, `vul4j_list.csv`, `kb_train_list.csv` – download the before/after-fix files of real CVEs
  (Vul4J for testing, Project KB for ML training; no repository is in both).
* `real_ml.py`, `real_ml_results.json` – the ML experiment on real fixes (result: AUC 0.53, near chance).
* `unit_cases.java.txt` – hand-written test cases for the detector (rename to .java to scan it).
