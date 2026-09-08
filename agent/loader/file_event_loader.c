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


    switch (event->type) {

    case FILE_OPEN:
        printf("OPEN PID=[%u] COMM=[%s], FILE=[%s] PATH=[%s] DEV=[%llu] MODE=[%u]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->dev,
               event->mode);
        break;



    case FILE_READ:
        printf("READ PID=[%u] COMM=[%s] FILE=[%s] PATH=[%s]\n",
           event->pid,
           event->comm,
           event->file_name,
           event->path);

        printf("\n");
        break;

    case FILE_WRITE:
        printf("WRITE PID=[%u] COMM=[%s] FILE=[%s] PATH=[%s]\n",
           event->pid,
           event->comm,
           event->file_name,
           event->path);

        printf("\n");
        break;


    case FILE_CREATE:
        printf("CREATE PID=[%u] COMM=[%s], FILE=[%s] PATH=[%s/%s] DEV=[%llu] MODE=[%u]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->file_name,
               event->dev,
               event->mode);

        printf("\n");
        break;


    case FILE_DELETE:
        printf("DELETE PID=[%u] COMM=[%s], FILE=[%s] PATH=[%s/%s]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->file_name);

        printf("\n");
        break;
        

    case FILE_RENAME:
        printf("RENAME PID=[%u] COMM=[%s] OLD_FILE=[%s] OLD_PATH=[%s] NEW_FILE=[%s] NEW_PATH=[%s]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->new_file_name,
               event->new_path);


        printf("\n");
        break;


    case DIR_DELETE:
        printf("DIR_DELETE PID=[%u] COMM=[%s] DIR_NAME=[%s] PATH=[%s]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path);

        printf("\n");
        break;


    case FILE_LINK:
        printf("LINK PID=[%u] COMM=[%s] FILE=[%s] PATH=[%s] NEW_FILE=[%s]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->new_file_name);

        printf("\n");
        break;
    
    
    case FILE_SYMLINK:
        printf("SYMLINK PID=[%u] COMM=[%s] LINK=[%s] PATH=[%s] TARGET=[%s]\n",
               event->pid,
               event->comm,
               event->file_name,
               event->path,
               event->new_path);

        printf("\n");
        break;


    case FILE_CHMOD:
        printf("CHMOD PID=[%u] COMM=[%s] PATH=[%s] MODE=[%u]\n",
               event->pid,
               event->comm,
               event->path,
               event->mode);

        printf("\n");
        break;


    case FILE_CHOWN:
        printf("CHOWN PID=[%u] COMM=[%s] PATH=[%s] UID=[%u] GID=[%u]\n",
               event->pid,
               event->comm,
               event->path,
               event->mode,
               event->flags);

        printf("\n");
        break;



    default:
        printf("UNKNOWN TYPE=[%d]\n", event->type);
        break;
}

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
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "file_open");
    struct bpf_program *prog2 = bpf_object__find_program_by_name(obj, "file_permission");
    struct bpf_program *prog3 = bpf_object__find_program_by_name(obj, "path_mknod");
    struct bpf_program *prog4 = bpf_object__find_program_by_name(obj, "path_unlink");
    struct bpf_program *prog5 = bpf_object__find_program_by_name(obj, "path_rename");
    struct bpf_program *prog6 = bpf_object__find_program_by_name(obj, "path_mkdir");
    struct bpf_program *prog7 = bpf_object__find_program_by_name(obj, "path_rmdir");
    struct bpf_program *prog8 = bpf_object__find_program_by_name(obj, "path_symlink");
    struct bpf_program *prog9 = bpf_object__find_program_by_name(obj, "path_link");
    struct bpf_program *prog10 = bpf_object__find_program_by_name(obj, "path_chmod");
    struct bpf_program *prog11 = bpf_object__find_program_by_name(obj, "path_chown");





    if (!prog || !prog2 || !prog3 || !prog4 ||!prog5 || !prog6 || !prog7 || !prog8 ||  !prog9 || !prog10 || !prog11 ) {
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
    struct bpf_link *link2 = bpf_program__attach(prog2);
    struct bpf_link *link3 = bpf_program__attach(prog3);
    struct bpf_link *link4 = bpf_program__attach(prog4);
    struct bpf_link *link5 = bpf_program__attach(prog5);
    struct bpf_link *link6 = bpf_program__attach(prog6);
    struct bpf_link *link7 = bpf_program__attach(prog7);
    struct bpf_link *link8 = bpf_program__attach(prog8);
    struct bpf_link *link9 = bpf_program__attach(prog9);
    struct bpf_link *link10 = bpf_program__attach(prog10);
    struct bpf_link *link11 = bpf_program__attach(prog11);

    if (!link) {
        fprintf(stderr, "Failed to attach file_open\n");
        return 1;
    }

    if (!link2) {
        fprintf(stderr, "Failed to attach permession\n");
        return 1;
    }
    if (!link3) {
        fprintf(stderr, "Failed to attach path_mknod\n");
        return 1;
    }
    if (!link4) {
        fprintf(stderr, "Failed to attach path_unlink\n");
        return 1;
    }
    if (!link5) {
        fprintf(stderr, "Failed to attach path_rename\n");
        return 1;
    }

    if (!link6) {
        fprintf(stderr, "Failed to attach path_mkdir\n");
        return 1;
    }

    if (!link7) {
        fprintf(stderr, "Failed to attach path_rmdir\n");
        return 1;
    }

    if (!link8) {
        fprintf(stderr, "Failed to attach path_symlink\n");
        return 1;
    }
    
    if (!link9) {
        fprintf(stderr, "Failed to attach path_link\n");
        return 1;
    }

    if (!link10) {
        fprintf(stderr, "Failed to attach path_chmod\n");
        return 1;
    }

    if (!link11) {
        fprintf(stderr, "Failed to attach path_chown\n");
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
    bpf_link__destroy(link2);
    bpf_link__destroy(link3);
    bpf_link__destroy(link4);
    bpf_link__destroy(link5);
    bpf_link__destroy(link6);
    bpf_link__destroy(link7);
    bpf_link__destroy(link8);
    bpf_link__destroy(link9);
    bpf_link__destroy(link10);
    bpf_link__destroy(link11);
    bpf_object__close(obj);
}
