=================================================================
Zeek package to detect Kaspersky anti-virus products on a network
=================================================================

Kaspersky products fetch their updates over plain HTTP. This package raises
notices when it sees those update downloads, so that hosts running the
products can be found.

Notices
-------

``Kaspersky::Mime`` and ``Kaspersky::UserAgent``
    An HTTP response whose body Zeek identifies as a Kaspersky update file
    (``application/x-kaspavupdate`` or ``application/x-kaspavdb``). The two
    notices are raised together, on the same condition; despite its name,
    ``UserAgent`` does not look at the User-Agent header.

``Kaspersky::URL``
    A request to a known update server (``Kaspersky::kaspersky_ips``) for a URL
    that is not on the list of known update URLs: a new URL on a known server.
    A URL counts as known when it contains one of the listed paths.

``Kaspersky::IP``
    A request for a known update URL to a server that is not in
    ``Kaspersky::kaspersky_ips``: a new server.

``Mime`` and ``UserAgent`` are suppressed for an hour per client and file
type, ``URL`` and ``IP`` for an hour per client. All four get
``Notice::ACTION_EMAIL``; mail is only sent if ``Notice::mail_dest`` is set.

Example (from the test trace)::

    src        dst         note                  msg
    10.1.0.8   192.0.2.10  Kaspersky::Mime       Kaspersky application/x-kaspavupdate seen from host 10.1.0.8
    10.1.0.9   192.0.2.10  Kaspersky::URL        GET http://192.0.2.10/updaters/updater.xml.test
    10.1.0.10  192.0.2.80  Kaspersky::IP         GET http://192.0.2.80/updaters/updater.xml.dif

Installation
------------

::

    zkg install https://github.com/initconf/detect-kaspersky

or copy the directory somewhere on ``ZEEKPATH`` and add to ``local.zeek``::

    @load detect-kaspersky/scripts

Configuration
-------------

``Kaspersky::kaspersky_ips``
    Known update servers. Add your own observations with a redef::

        redef Kaspersky::kaspersky_ips += { 192.0.2.10 };

``Kaspersky::watched_kasperksy_urls``
    Pattern of known update URLs, set in ``scripts/kaspersky_urls.zeek``. (The
    name is spelled this way in the script.) Load the package through
    ``scripts/``: the detection script alone has no value for it.

``Kaspersky::watched_resp_mime_types``
    Pattern of the file types that raise ``Mime`` and ``UserAgent``.

Limits
------

- Plain HTTP only.
- The server addresses and the URL list were collected in 2018 and 2019 and
  have not been refreshed. Expect ``Kaspersky::IP`` for current update
  servers, and ``Kaspersky::URL`` for any other request to a listed address.
  The file-type notices do not depend on either list.
- ``scripts/config.zeek`` and ``scripts/config/`` are an unfinished
  Config-framework variant of the lists. It is not loaded and does not work
  as shipped; the ``Kaspersky::ConfigFileReadFail`` notice belongs to it.
- ``tests/kaspersky-dns/`` holds old notes (server names and addresses), not
  tests. The script among them is not meant to run.

Tests
-----

::

    cd tests && btest -d

Three tests on one synthetic trace: every notice type, the same trace without
the test's server list, and bare mode. They need btest and an installed Zeek,
no Zeek source tree. Passed on Zeek 8.1.1, 8.2.1 and 9.0-dev; ``zkg.meta``
asks for 8.1 or later because older versions were not tested.

The trace is built by ``tests/Traces/make-trace.py`` (python3, standard
library only) and comes out byte for byte the same on every run. Its file
bodies are the four magic bytes Zeek looks for followed by zero bytes: no
vendor data is included.
