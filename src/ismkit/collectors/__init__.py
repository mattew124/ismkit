"""Read-only collectors. Each module is one self-contained standard-library script, so it can be
sent to a host over SSH: it only reads, prints an ``ismkit.facts/1`` document, and leaves out what
it could not read."""
