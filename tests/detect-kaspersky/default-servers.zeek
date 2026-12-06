# @TEST-DOC: Without the test's server list, 192.0.2.10 is not a known update server: a listed URL requested from it raises Kaspersky::IP (once per client) and the unlisted one raises nothing. The file-type notice does not depend on the server.
#
# @TEST-EXEC: zeek -C -r $TRACES/kaspersky-updates.pcap $PACKAGE %INPUT
# @TEST-EXEC: zeek-cut src dst note msg < notice.log > notices.out
# @TEST-EXEC: ! grep -q Kaspersky::URL notices.out
# @TEST-EXEC: btest-diff notices.out
