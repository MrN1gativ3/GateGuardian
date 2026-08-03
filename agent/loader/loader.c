#include <stdio.h>
#include <stdarg.h>
#include <bpf/libbpf.h>

static int libbpf_print_fn(enum libbpf_print_level level,
                           const char *format,
                           va_list args)
{
    return vfprintf(stderr, format, args);
}


int main(){
    libbpf_set_print(libbpf_print_fn);

    struct bpf_object *obj;

    obj = bpf_object__open_file("trace.bpf.o", NULL);

    if(!obj)
        return 1;

    if (bpf_object__load(obj))
        return 1;

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "trace_exec");

    struct bpf_link *link = bpf_program__attach(prog);
    
    getchar();

    bpf_link__destroy(link);
    bpf_object__close(obj);
}
