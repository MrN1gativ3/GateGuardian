#include "../include/events.h"

#include <bpf/libbpf_legacy.h>
#include <bpf/libbpf.h>

#include <stdio.h>
#include <stdarg.h>
#include <fcntl.h>


/*
 * libbpf logging callback.
 *
 * libbpf normally writes its diagnostic messages to stderr.
 * This callback allows us to control where those messages go.
 *
 * The detailed libbpf output is especially useful while developing
 * and debugging BPF program loading, CO-RE relocations and attachment.
 */
static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format,
                           va_list args)
{
    return vfprintf(stderr, format, args);
}


/*
 * Decode Linux open() flags into human-readable names.
 *
 * The access mode is stored in the lower bits of the flags and must
 * be handled separately using O_ACCMODE.
 *
 * The remaining flags are individual bit flags and can be checked
 * independently using bitwise AND.
 */
static void print_open_flags(__u32 flags)
{
    int first = 1;

    printf("FLAGS=[");


    /*
     * Access mode
     *
     * O_RDONLY, O_WRONLY and O_RDWR are mutually exclusive.
     * They are therefore decoded using a switch instead of
     * checking them like normal bit flags.
     */
    switch (flags & O_ACCMODE) {
        case O_RDONLY:
            printf("RDONLY");
            first = 0;
            break;

        case O_WRONLY:
            printf("WRONLY");
            first = 0;
            break;

        case O_RDWR:
            printf("RDWR");
            first = 0;
            break;
    }


    /*
     * Print additional open flags.
     *
     * The macro keeps the output formatting consistent:
     *
     * FLAGS=[RDWR|O_CREAT|O_CLOEXEC]
     *
     * rather than printing every flag on a separate line.
     */
    #define PRINT_FLAG(flag)                         \
    do {                                             \
        if (flags & (flag)) {                        \
            if (!first)                              \
                printf("|");                        \
            printf(#flag);                           \
            first = 0;                               \
        }                                            \
    } while (0)

    PRINT_FLAG(O_CREAT);
    PRINT_FLAG(O_EXCL);
    PRINT_FLAG(O_TRUNC);
    PRINT_FLAG(O_APPEND);
    PRINT_FLAG(O_NONBLOCK);
    PRINT_FLAG(O_DIRECTORY);
    PRINT_FLAG(O_NOFOLLOW);
    PRINT_FLAG(O_CLOEXEC);
    PRINT_FLAG(O_SYNC);
    PRINT_FLAG(O_DSYNC);

#undef PRINT_FLAG


    /*
     * If none of the known flags were set, print 0 so that
     * the output still clearly shows that the flag value is empty.
     */
    if (first)
        printf("0");

    printf("]");
}


/*
 * Ring-buffer event handler.
 *
 * libbpf calls this function whenever a new event is received
 * from the eventsBuffer ring buffer created by the BPF program.
 *
 * 'data' points to the file_event structure submitted by
 * bpf_ringbuf_submit() in the kernel.
 */
static int event_handler(void *ctx, void *data, size_t len)
{
    struct file_event *event = data;


    /*
     * Print the basic file-open information collected by the
     * BPF program.
     */
    printf("Open PID=[%d] COMM=[%s], FILE=[%s] PATH=[%s]\n",
           event->pid,
           event->comm,
           event->file_name,
           event->path);


    /*
     * Decode the raw kernel open flags into readable names.
     */
    print_open_flags(event->flags);

    printf("\n");

    return 0;
}


int main()
{
    /*
     * Register our libbpf logging callback before interacting
     * with the BPF object so that loader diagnostics are visible.
     */
    libbpf_set_print(libbpf_print_fn);


    /*
     * BPF object represents the compiled file.bpf.o program,
     * including its programs, maps and BTF information.
     */
    struct bpf_object *obj;


    /*
     * Open the compiled BPF object.
     *
     * At this stage libbpf parses the ELF object but the BPF
     * programs have not been loaded into the kernel yet.
     */
    obj = bpf_object__open_file("../bpf/file.bpf.o", NULL);

    if (!obj)
        return 1;


    /*
     * Load the BPF object into the kernel.
     *
     * This is where the verifier checks the BPF program and
     * where maps are created.
     */
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }


    /*
     * Find our file_open BPF program by the name generated
     * from the BPF source.
     */
    struct bpf_program *prog =
        bpf_object__find_program_by_name(obj, "file_open");

    if (!prog) {
        fprintf(stderr, "Program not found\n");
        return 1;
    }


    /*
     * Attach the loaded BPF program to its declared hook.
     *
     * Because the program uses:
     *
     *     SEC("lsm/file_open")
     *
     * libbpf attaches it to the LSM file_open hook.
     */
    struct bpf_link *link = bpf_program__attach(prog);

    if (!link) {
        fprintf(stderr, "Failed to attach\n");
        return 1;
    }


    /*
     * Find the ring-buffer map created by the BPF program.
     *
     * The kernel-side program writes file events into this map,
     * while userspace consumes them.
     */
    struct bpf_map *map;

    map = bpf_object__find_map_by_name(obj, "eventsBuffer");

    if (!map) {
        fprintf(stderr, "Cannot find ring buffer\n");
        return 1;
    }


    /*
     * Get the file descriptor of the ring-buffer map.
     *
     * libbpf uses this FD to create the userspace ring-buffer
     * reader.
     */
    int map_fd = bpf_map__fd(map);


    /*
     * Create the userspace ring-buffer reader.
     *
     * Whenever the kernel submits an event using
     * bpf_ringbuf_submit(), libbpf invokes event_handler().
     */
    struct ring_buffer *rb;

    rb = ring_buffer__new(map_fd, event_handler, NULL, NULL);

    if (!rb) {
        fprintf(stderr, "Failed Ring Buffer Creation\n");
        return 1;
    }


    /*
     * Continuously poll the ring buffer for new events.
     *
     * A timeout of 100 ms means the call waits for events
     * for up to 100 milliseconds before returning.
     */
    while (1) {
        ring_buffer__poll(rb, 100);
    }


    /*
     * Cleanup.
     *
     * This code is normally unreachable because of the
     * infinite polling loop above, but it is kept here for
     * completeness if the loop is later changed to terminate.
     */
    bpf_link__destroy(link);
    bpf_object__close(obj);
}
