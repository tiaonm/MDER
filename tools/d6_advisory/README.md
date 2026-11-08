# D6 external advisory tool 0.1.0rc4

This version implements the approved positive gate, inventory, ten-package pilot,
full-manifest analysis and bound retest. It is not a native platform security Run.

From the workspace, use Python 3.12.3 with `-X utf8 -B` and the recorded PyYAML
6.0.3 runtime. `d6.py` without `--execute` performs no task I/O. The executable
gate verifies its own baseline, the explicit D6 approval, original RC7/v4 files,
the exact three YAML declarations, fixture source digest and fixed oracle before
making any request. It queries only `api.osv.dev` and never installs or executes
the target package, starts a target, or writes the platform database.

`--execute --workspace <workspace>` retains all request/response originals and
produces a new result/report/ZIP. An unavailable source or withdrawn/missing
original advisory stops the gate. No replacement advisory is allowed. Exit 0
means that this mode completed; exit 2 means it did not. Read the result as well.

Modes after a same-version positive result, each writing a new batch:
- `--mode calibrate --input <folder> --positive-result <result>` measures the ten
  names fixed in the approved document, including pages, details and evidence.
- `--mode analyze --input <folder> --positive-result <result> --limits <profile>`
  requires limits bound to ten complete measurements and the exact input bytes.
- `--mode boundary --input <folder> --positive-result <result>` checks the
  original specified advisory at the fixed version. Other advisories may match.

Source files are frozen to a distinct release and baseline before live use.
Changes require a new tool version/baseline, preserving earlier releases and
observations. RC7, report template v4 and their old evidence remain separate.

RC2 corrects two excess restrictions found by the first live RC1 observation:
independently closed ranges are a union even when branches are listed in a
different order, and unrelated version-list formats cannot negate definite
membership. Unknown range endpoints still prevent a candidate verdict. The
original fixture, advisory ID, oracle, RC1 release and failed evidence are kept.

RC3 adds the approved full chain and metadata-only recognition that explicit
public a/b/rc prereleases cannot equal a supported numeric stable input. It does
not accept those formats as inventory versions or range endpoints. Project
adaptation is only three closed declarative YAML files. Four security values
remain separate from all quality statistics. A delivered ZIP is not a passing
verdict; an unconfirmed helper retains responsibility and prevents packaging.

RC4 corrects analyze/analysis producer-consumer naming and persists the complete
analysis observation before report generation. The RC3 full-query originals and
failed delivery remain; a fresh same-version positive, pilot and limits are
required before RC4 performs another full analysis.
