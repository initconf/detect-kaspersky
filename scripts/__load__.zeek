@load ./detect-kaspersky.zeek
@load ./kaspersky_urls.zeek

redef Kaspersky::kaspersky_ips += { 80.231.123.131, 193.45.6.7, 4.28.136.42, 38.117.98.196, 37.48.82.67 };
