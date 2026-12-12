# shellcheck shell=bash
# D8: TMOUT=900 (15 minutes) everywhere, readonly and exported.
# M-1 accounts_tmout: the SSG check wants the 'typeset|declare -xr TMOUT=' form.
typeset -xr TMOUT=900
