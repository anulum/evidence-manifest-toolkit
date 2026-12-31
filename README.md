<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
EVIDENCE-MANIFEST-TOOLKIT — source and configuration provenance
-->

<p align="center">
  <img src="docs/assets/evidence-manifest-toolkit_header.png" width="1280" alt="Evidence Manifest Toolkit: Canonical bytes, seals and offline verification">
</p>

# Evidence Manifest Toolkit

[![CI](https://github.com/anulum/evidence-manifest-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/anulum/evidence-manifest-toolkit/actions/workflows/ci.yml)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/anulum)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-anulum-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/anulum)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://spdx.org/licenses/AGPL-3.0-or-later.html)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25539421.svg)](https://doi.org/10.5281/zenodo.25539421)

Local repository validation infrastructure and a Python evidence runtime under development. The source module exports canonicalisation, byte references, inspection, difference, seal, verification and detached-assertion admission, with five offline commands. Read the [Python API](docs/api.md) and [Offline CLI](docs/offline-cli.md) for their inputs and result semantics.

Evidence Manifest Toolkit is part of the **SC Neuromorphic Computing Systems** group (SC-NEUROMORPHIC-COMPUTING-SYSTEMS). The [group and project map](https://github.com/anulum/sc-neurocore/blob/main/docs/ecosystem.md) shows the whole programme and where this repository sits in it.

The repository records `architecture_only` maturity. Its qualified capability, claim and schema inventories remain empty. Installed packaging and operational root, signer, clock and domain qualification are not supplied by this checkout. Common report eligibility and command completion do not establish scientific acceptance.

The implemented infrastructure checks local metadata, attribution, workflows, dependency alignment, documentation and inventory. The preflight command combines those gates with the complete development-tool checks. A successful report covers only the requested local repository operation.

The workflow guard also accepts an optional local outcome projection.
It requires a valid static graph and a successful result of every called workflow, and refuses skipped,
cancelled or unrun work. Supplied values do not authenticate a hosted run.

```sh
.venv/bin/python tools/check_repository_metadata.py --root . --json
.venv/bin/python tools/check_repository_inventory.py --root . --json
.venv/bin/python tools/preflight.py --root . --profile local-scaffold --json
```

Preflight gives each of its 17 roles 120 seconds. The complete test suite needs
longer, so its role reports `unavailable` and preflight then exits with 3. Run the
suite with `make test`; the hosted workflow runs it in sixteen parts.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the locked development environment, [VALIDATION.md](VALIDATION.md) for result semantics and [ARCHITECTURE.md](ARCHITECTURE.md) for the boundary. What qualification still needs is in [ROADMAP.md](ROADMAP.md).

The current version is 0.2.0. [10.5281/zenodo.25539421](https://doi.org/10.5281/zenodo.25539421) leads to the newest archived release; the first one, 0.1.0, is [10.5281/zenodo.25539422](https://doi.org/10.5281/zenodo.25539422). No package is published to a package index, and no service is hosted.

The licence is [AGPL-3.0-or-later](LICENSE). Commercial licensing enquiries use <protoscience@anulum.li>. Security reports use the private route in [SECURITY.md](SECURITY.md). No donor roster has been supplied; no sponsorship identities are claimed.

<p align="center">
  <a href="https://www.anulum.li">
    <img src="docs/assets/protoscience_logo.png" height="44" alt="PROTOSCIENCE">
  </a>
  <br><br>
  <a href="https://www.anulum.li">
    <img src="docs/assets/brand/anulum_aaa_transparent.png" height="70" alt="ANULUM">
  </a>
  &nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.anulum.li">
    <img src="docs/assets/fortis_studio_logo.jpg" height="70" alt="Fortis Studio">
  </a>
  <br>
  <em>Developed by <a href="https://www.anulum.li">ANULUM</a> / Fortis Studio under PROTOSCIENCE</em>
</p>

## Text and data mining reservation

The rightsholder, Miroslav Šotek (ANULUM), expressly reserves the use of the
works in this repository for text and data mining, including the collection of
this content for, and its use in, training, fine-tuning or evaluating machine
learning and artificial intelligence models, in accordance with Article 4(3) of
Directive (EU) 2019/790 and the national provisions transposing it.

No permission for such use has been granted beyond what the licence in
`LICENSE` grants. This reservation does not change that licence: uses the
licence permits remain permitted on its terms, including its attribution and
share-alike conditions.

Reservation made on 2026-11-22. Requests for permission: contact the
rightsholder through the contact listed in this repository.
