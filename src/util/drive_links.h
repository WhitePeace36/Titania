/* The letters with a link in the prefix's dosdevices (bit 0: A), from one listing of the folder; all bits when it cannot be read
 * (src/file_path.cpp). */
#pragma once
#include <stdint.h>
uint32_t tt_drive_links(void);
