#include "rules_internal.h"

#include <string.h>

#define FIELD(name, id, type, sources, capabilities) \
    {name, id, type, GG_VALUE_INVALID, sources, capabilities}

/* GGR exposes detection concepts, not the complete eBPF record layout. */
static const struct gg_field_schema fields[] = {
    FIELD("operation", GG_FIELD_EVENT_OPERATION, GG_VALUE_STRING,
          GG_SOURCE_MASK_ALL, 0),

    FIELD("file.name", GG_FIELD_FILE_NAME, GG_VALUE_STRING,
          GG_SOURCE_MASK_FILE, 0),
    FIELD("file.path", GG_FIELD_FILE_FULL_PATH, GG_VALUE_PATH,
          GG_SOURCE_MASK_FILE, 0),
    FIELD("file.owner", GG_FIELD_FILE_OWNER_NAME, GG_VALUE_STRING,
          GG_SOURCE_MASK_FILE, 0),
    FIELD("file.executable", GG_FIELD_FILE_EXECUTABLE, GG_VALUE_BOOL,
          GG_SOURCE_MASK_FILE, 0),

    FIELD("process.name", GG_FIELD_PROCESS_NAME, GG_VALUE_STRING,
          GG_SOURCE_MASK_ALL, 0),
    FIELD("process.path", GG_FIELD_PROCESS_PATH, GG_VALUE_PATH,
          GG_SOURCE_MASK_ALL, 0),
    FIELD("process.command_line", GG_FIELD_PROCESS_COMMAND_LINE,
          GG_VALUE_STRING, GG_SOURCE_MASK_ALL, GG_CAP_COMMAND_LINE),
    FIELD("process.parent_name", GG_FIELD_PROCESS_PARENT_NAME,
          GG_VALUE_STRING, GG_SOURCE_MASK_PROCESS, GG_CAP_PARENT),
    FIELD("process.parent_path", GG_FIELD_PROCESS_PARENT_PATH,
          GG_VALUE_PATH, GG_SOURCE_MASK_PROCESS, GG_CAP_PARENT),
    FIELD("process.user", GG_FIELD_PROCESS_USER_NAME, GG_VALUE_STRING,
          GG_SOURCE_MASK_ALL, 0),

    FIELD("network.protocol", GG_FIELD_NETWORK_PROTOCOL, GG_VALUE_STRING,
          GG_SOURCE_MASK_NETWORK, 0),
    FIELD("network.source_ip", GG_FIELD_NETWORK_SOURCE_IP, GG_VALUE_STRING,
          GG_SOURCE_MASK_NETWORK, 0),
    FIELD("network.source_port", GG_FIELD_NETWORK_SOURCE_PORT,
          GG_VALUE_INTEGER, GG_SOURCE_MASK_NETWORK, 0),
    FIELD("network.destination_ip", GG_FIELD_NETWORK_DESTINATION_IP,
          GG_VALUE_STRING, GG_SOURCE_MASK_NETWORK, 0),
    FIELD("network.destination_port", GG_FIELD_NETWORK_DESTINATION_PORT,
          GG_VALUE_INTEGER, GG_SOURCE_MASK_NETWORK, 0),
};

const struct gg_field_schema *gg_schema_find(const uint8_t *name, size_t size)
{
    size_t index;
    for (index = 0; index < sizeof(fields) / sizeof(fields[0]); index++) {
        if (strlen(fields[index].name) == size &&
            memcmp(fields[index].name, name, size) == 0)
            return &fields[index];
    }
    return NULL;
}

bool gg_schema_supports_source(const struct gg_field_schema *field,
                               enum gg_source_kind source)
{
    return field && (field->sources & (1u << source)) != 0;
}
