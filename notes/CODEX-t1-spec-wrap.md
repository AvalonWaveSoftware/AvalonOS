# t1 spec wrap notes

Rewrapped the software-center RPM description without changing its words.
All lines in that paragraph are at most 76 characters.

CERT self-check (STR): This is a line-break-only packaging text change; it
changes no runtime string handling or behavior. The existing wording remains
unchanged and contains neither ratatui nor pkexec.

Verification: awk checked every %description section and found no lines over
79 characters. A comparison with HEAD confirmed identical paragraph words and
no spec changes outside that paragraph.

Gaps: None identified.
