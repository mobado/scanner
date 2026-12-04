# Versions that passed the lab's helper test

A file `<version>.txt` here (for example `0.33.0.txt`) says that this version's pkexec helper
passed the offline lab's test on KDE, GNOME and Xfce:
`sh scripts/offline-lab/as-scanlab.sh helper --desktop all`.

From 0.32.0 on, the apt repository moves a version from the **testing** suite to **stable**
only when its file is here on `main` (`.github/workflows/apt-repo.yml`, `LAB_REQUIRED_FROM`).
Without it the version stays in testing, also when the workflow is started with `promote`.

The file is the run's `summary.txt`, copied as it is, from
`target/scanlab-results/<run>/summary.txt`. Run the test with the released version installed in
the lab (build the `.deb` of the tag, then run the test). CI checks that every file here is the
summary of a passing run on all three desktops (`scripts/check-lab-passed.py`). See
[docs/development.md](../development.md).
