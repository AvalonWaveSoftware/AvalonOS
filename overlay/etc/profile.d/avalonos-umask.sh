# CIS umask 027 for login shells that source profile.d.
# cis-apply also sets UMASK in /etc/login.defs, /etc/profile and /etc/bashrc
# because those are the paths the SCAP checks read.
umask 027
