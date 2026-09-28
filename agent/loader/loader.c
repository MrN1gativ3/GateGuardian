#include "../include/events.h"

#include <bpf/libbpf.h>

#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>


static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format,
                           va_list args)
{
    return vfprintf(stderr, format, args);
}


static int process_event_handler(void *ctx, void *data, size_t len)
{
    struct process_event *event = data;

    switch (event->type) {

    case PROCESS_EXEC:
        printf("EXEC "
               "PID=[%u] "
               "TGID=[%u] "
               "UID=[%u] "
               "GID=[%u] "
               "COMM=[%s] "
               "FILE=[%s]\n",
               event->pid,
               event->tgid,
               event->uid,
               event->gid,
               event->comm,
               event->filename);
        break;

    case PROCESS_FORK:
        printf("FORK "
               "PID=[%u] "
               "PPID=[%u] "
               "COMM=[%s]\n",
               event->pid,
               event->ppid,
               event->comm);
        break;

    case PROCESS_EXIT:
        printf("EXIT "
               "PID=[%u] "
               "COMM=[%s] "
               "EXIT_CODE=[%u]\n",
               event->pid,
               event->comm,
               event->exit_code);
        break;

    default:
        printf("UNKNOWN PROCESS EVENT TYPE=[%d]\n",
               event->type);
        break;
    }

    return 0;
}


int main(void)
{
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link;
    struct bpf_map *map;
    struct ring_buffer *rb;

    struct bpf_program *fork_prog;
    struct bpf_link *fork_link;
    libbpf_set_print(libbpf_print_fn);


    /*
     * Open process BPF object.
     */
    obj = bpf_object__open_file("../bpf/process.bpf.o", NULL);

    if (!obj) {
        fprintf(stderr, "Failed to open process BPF object\n");
        return 1;
    }


    /*
     * Load BPF object into the kernel.
     */
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load process BPF object\n");
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Find execve tracepoint program.
     */
    prog = bpf_object__find_program_by_name(obj, "trace_execve");

    if (!prog) {
        fprintf(stderr, "Failed to find trace_execve\n");
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Attach tracepoint.
     */
    link = bpf_program__attach(prog);

    if (!link) {
        fprintf(stderr, "Failed to attach trace_execve\n");
        bpf_object__close(obj);
        return 1;
    }

    fork_prog = bpf_object__find_program_by_name(obj, "trace_process_fork");

    if (!fork_prog) {
        fprintf(stderr, "Failed to find trace_process_fork\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }

    fork_link = bpf_program__attach(fork_prog);

    if (!fork_link) {
        fprintf(stderr, "Failed to attach trace_process_fork\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Find process ring buffer.
     */
    map = bpf_object__find_map_by_name(obj, "processEventsBuffer");

    if (!map) {
        fprintf(stderr, "Failed to find processEventsBuffer\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }


    /*
     * Create userspace ring-buffer reader.
     */
    rb = ring_buffer__new(
        bpf_map__fd(map),
        process_event_handler,
        NULL,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "Failed to create process ring buffer\n");
        bpf_link__destroy(link);
        bpf_object__close(obj);
        return 1;
    }


    printf("GateGuardian process monitor started...\n");


    /*
     * Continuously consume process events.
     */
    while (1) {
        int err = ring_buffer__poll(rb, 100);

        if (err < 0) {
            fprintf(stderr,
                    "Ring buffer polling failed: %d\n",
                    err);
            break;
        }
    }


    /*
     * Cleanup.
     */
    ring_buffer__free(rb);
    bpf_link__destroy(link);
    bpf_object__close(obj);

    return 0;
}
