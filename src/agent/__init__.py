"""
Phase 7C investigation runtime.

One runtime with interchangeable policies over the four read-only tools, called
in-process through the `DisclosureGateway`. A model is untrusted: it sees only disclosed
views and handles, and every structured claim it makes is checked in code. Results are
advisory; a human analyst decides.
"""
