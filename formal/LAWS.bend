# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Rezolv top-level formal specification manifest (human-owned / CODEOWNERS-protected).
# Aggregates all 7 formal law modules verified by `bend formal/PROOF.bend --verdict`.
import Base
import ./authz/LAWS.bend as AuthzLaws
import ./ticket_sla/LAWS.bend as TicketSlaLaws
import ./mail_delivery/LAWS.bend as MailDeliveryLaws
import ./mail_inbound/LAWS.bend as MailInboundLaws
import ./net_html/LAWS.bend as NetHtmlLaws
import ./privacy_graph/LAWS.bend as PrivacyGraphLaws
import ./crypto_fle/LAWS.bend as CryptoFleLaws
