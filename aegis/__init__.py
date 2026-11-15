"""Aegis-FL: adaptive, heterogeneity-aware behavioural security on top of the fedsec platform.

Nothing in `fedsec/` is modified.  The package plugs in through `aegis.adapter.AegisFederation`,
a subclass of `fedsec.federation.Federation`.

Threat-model assumption (see paper, Section 3): behaviour summaries are computed hospital-side and
*claimed* to the auditor.  A claim is only binding when the auditor opens the committed update (an audit),
at which point the claimed summary is recomputed and compared.  The server only ever sees the aggregate.
"""
