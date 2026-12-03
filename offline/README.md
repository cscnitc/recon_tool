# CSC Recon offline

Use this package to turn saved DNS, service, URL, and JavaScript exports into reports.
Install it from the CSC checkout with `python -m pip install ./offline`, then run `recon --help`.

Use the CSC checkout's [README](../README.md) for the quick start and the
[manual](man/recon-tool.1) for flags, file formats, and exit codes.
Run `recon run` for saved inputs and `recon merge` for processed files.
The optional HTTP health check uses loopback.
