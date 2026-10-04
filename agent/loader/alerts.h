#ifndef GATEGUARDIAN_ALERTS_H
#define GATEGUARDIAN_ALERTS_H

#include "detection.h"

void emit_alerts(struct detection_result result, uint64_t timestamp,
                 uint32_t pid, uint32_t tgid, uint64_t process_start_ns,
                 const char *comm, const char *source);

#endif
