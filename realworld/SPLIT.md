# Real-world evaluation split (decided before building detector v2)
Development (allowed to look at failures while improving the detector):
  - OWASP Benchmark (training data of the ML model)
  - OWASP WebGoat (f72e175)
  - Google Gson (e44a74a), Apache Commons Lang (17fcab9)   [clean]
Held-out test (only measured, never inspected to tune rules):
  - SasanLabs VulnerableApp (5e5cb7b): 198 endpoint methods labelled by the authors (57 SECURE, 141 vulnerable)
  - Vul4J real CVEs: before-fix (vulnerable) vs after-fix (fixed) files
  - Apache Commons IO (ad45beb), Apache Commons Text (a346c30), Spring PetClinic (3be767b)   [clean]
ML training on real code (RW4): Project KB / Vulas fix commits, excluding every repository and CVE in Vul4J.

## Change on 29 Dec 2026 (recorded honestly)
After two held-out measurements (v4a, v4b) the VulnerableApp score did not move and Commons IO showed new false alarms.
To keep a clean test, VulnerableApp and Commons IO were MOVED TO DEVELOPMENT (their failures may now be inspected),
and three NEW held-out sets were added before any of them was scanned:
  - JoyChou93 java-sec-code: Spring endpoints whose URL marks them vulnerable ("vul"/"vuln") or safe ("sec"/"safe")
  - Apache Commons Codec, Apache Commons Collections, JHipster sample app   [clean]
Vul4J CVEs, Commons Text and Spring PetClinic stay held-out.
