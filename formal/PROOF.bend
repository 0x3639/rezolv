# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Rezolv top-level formal proof manifest.
# Checked via: bend formal/PROOF.bend --verdict -> ALL PROOFS CHECK
import Base
import ./LAWS.bend as RootLaws
import ./authz/PROOF.bend as AuthzProof
import ./ticket_sla/PROOF.bend as TicketSlaProof
import ./mail_delivery/PROOF.bend as MailDeliveryProof
import ./mail_inbound/PROOF.bend as MailInboundProof
import ./net_html/PROOF.bend as NetHtmlProof
import ./privacy_graph/PROOF.bend as PrivacyGraphProof
import ./crypto_fle/PROOF.bend as CryptoFleProof
