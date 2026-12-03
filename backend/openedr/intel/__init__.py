"""Intelligence sharing with SEGARK, with the tenant's consent (contract K7; docs/features/intel-sharing.md).

* ``terms``: the versioned terms and the levels (0 off, 1 metadata, 2 + automatic samples, 3 + manual);
* ``sharing``: accept, change level and revoke (audited), and what the console shows;
* ``minimize``: tenant pseudonym, path generalization, refusal of records with personal data;
* ``records``/``samples``: what the exporter collects at each level (with a sample's ``hints``, SEGARK Labs C3);
* ``collect``: the automatic collection of new alerts' files from the agents (SEGARK Labs C2, off by default);
* ``batch``: signed batches (Ed25519, the installation key); ``client``: the HTTP calls to the intel;
* ``exporter``: the periodic service (``python -m openedr.intel``);
* ``global_reputation``: the cache of global verdicts the agent lookup reads (never blocks, fails open), and the
  retrospective alerts when a hash becomes ``known`` (SEGARK Labs C6);
* ``feed``: the SEGARK Labs' signed global reputation feed (phase 2, C7/C10): download or import, verification, the
  state, the lookup's prevention (``python -m openedr.intel.feed``; ``openedr intel import``).
"""
