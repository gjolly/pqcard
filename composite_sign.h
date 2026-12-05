/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef OPENPGP_COMPOSITE_SIGN_H
#define OPENPGP_COMPOSITE_SIGN_H

#define EF_PK_COMPOSITE_65 0x101Eu
#define EF_PK_COMPOSITE_87 0x101Fu

int cmd_composite_keypair(void);
int cmd_composite_sign(void);

#endif
