"""The seven specialised agents of the platform.

Import concrete pieces from their modules (``aisec_worker.agents.recon`` …) or the
registry (``aisec_worker.agents.registry.AGENTS``). This package ``__init__`` stays empty
on purpose: ``crews.runner`` imports ``agents.permissions``, and eager imports here
would create an import cycle.
"""
