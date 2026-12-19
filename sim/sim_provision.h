/*
 * FlashGuard simulation - factory / end-of-line provisioning helpers.
 *
 * These stand in for the programming station that puts the very first image
 * into a new ECU.  They go through the same HAL as the bootloader, so a test
 * can also run them under an armed power cut.
 */
#ifndef SIM_PROVISION_H
#define SIM_PROVISION_H

#include "sim_platform.h"

/* Erase the sectors needed for len bytes and program the image into slot. */
int sim_install_image(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len);

/* Install an image and mark it CONFIRMED and active in the boot control block. */
int sim_factory_provision(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len,
                          uint32_t version, uint32_t svn);

/* Install an image and mark it PENDING (trial boot) and active, as a completed update would. */
int sim_provision_pending(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len,
                          uint32_t version, uint32_t svn, uint8_t trial_boots);

#endif /* SIM_PROVISION_H */
