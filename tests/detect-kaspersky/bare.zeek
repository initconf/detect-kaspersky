# @TEST-DOC: The package parses on its own and works in bare mode.
#
# @TEST-EXEC: zeek --parse-only $PACKAGE
# @TEST-EXEC: zeek -b -C -r $TRACES/kaspersky-updates.pcap $PACKAGE $FILES/test-servers.zeek %INPUT
# @TEST-EXEC: test "$(grep -c Kaspersky:: notice.log)" = "6"
