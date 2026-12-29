# How to report a weakness

Please do not open a public issue or pull request for a weakness. Report it privately on GitHub:

1. Open <https://github.com/dfstio/mclean/security/advisories/new> (or in this repository, open the "Security" tab and choose "Report a vulnerability").
2. Write which version (`mclean --version`, or the commit), your operating system, what happens, and the smallest example that shows it.
3. Do not put a real key, token or password into the report. Made-up values are enough.

**What we want to know most:** a symbolic link or race that makes `mclean` read, rewrite or delete anything outside its planned targets; a bypass of the active-process, git-tracked-file, system-folder or Solana keypair guards; an AWS or Pulumi secret form in shell history that is missed or corrupts history; terminal escape sequences reaching output unescaped.

**Supported version:** the newest release only.
