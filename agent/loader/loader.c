#include "../include/events.h"
#include <bpf/libbpf_legacy.h>
#include <stdio.h>
#include <stdarg.h>
#include <bpf/libbpf.h>

static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format,
                           va_list args)
{
    return vfprintf(stderr, format, args);
}

// Event handler 
static int event_handler (void *ctx, void *data, size_t len){
    struct file_event *event = data;

    printf("Open PID=[%d] COMM=[%s], FILE=[%s]\n",event->pid, event->comm, event->file_name);

    return 0;
}



int main(){
    libbpf_set_print(libbpf_print_fn);


    

    // bpf object
    struct bpf_object *obj;

    // opening the bpf object file 
    obj = bpf_object__open_file("../bpf/file.bpf.o", NULL);

    if(!obj)
        return 1;
    // loadin the bpf object using bpf_object__load function 
    if (bpf_object__load(obj)) {
         fprintf(stderr, "Failed to load BPF object\n");
        return 1;
    }

    // finding the program from the bpf object and verfing it 
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "file_open");

    if (!prog) {
    fprintf(stderr, "Program not found\n");
    return 1;
    }

    // atttaching the program 
    struct bpf_link *link = bpf_program__attach(prog);
   
    if (!link) {
    fprintf(stderr, "Failed to attach\n");
    return 1;
    }


    struct bpf_map *map;
    map = bpf_object__find_map_by_name(obj, "eventsBuffer");
    
    if (!map){
        fprintf(stderr, "Cannot find ring buffer\n");
        return 1;
    }

    int map_fd = bpf_map__fd(map);

     // ring buffer reader 
     //
     struct ring_buffer *rb;
     rb = ring_buffer__new(map_fd, event_handler, NULL, NULL);
     if(!rb){
         fprintf(stderr,"Failed Ring Buffer Creation\n");
         return 1;
     }


    while (1){
        ring_buffer__poll(rb, 100);
    }

    bpf_link__destroy(link);
    bpf_object__close(obj);
}
