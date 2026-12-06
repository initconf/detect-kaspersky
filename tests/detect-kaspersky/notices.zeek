# @TEST-DOC: Every notice type on the synthetic trace (Traces/make-trace.py): update files by file type (Mime and UserAgent), an unlisted URL on a known server (URL), a listed URL on an unknown server (IP); the ordinary request raises nothing.
#
# @TEST-EXEC: zeek -C -r $TRACES/kaspersky-updates.pcap $PACKAGE $FILES/test-servers.zeek %INPUT
# @TEST-EXEC: zeek-cut src dst note msg < notice.log > notices.out
# @TEST-EXEC: test "$(grep -c Kaspersky:: notices.out)" = "6"
# @TEST-EXEC: ! grep -q 10.1.0.11 notices.out
# @TEST-EXEC: btest-diff notices.out
