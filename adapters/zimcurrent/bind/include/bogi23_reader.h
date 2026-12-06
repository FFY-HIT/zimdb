#ifndef CURRENT_BIND_READER_H
#define CURRENT_BIND_READER_H
#include <stddef.h>
#include <stdint.h>
#define ZIR3_NTYPES_MAX 128u
typedef struct {void* handle;char* origin;char** owners;size_t owner_count;char** nsec_owners;size_t nsec_count;int secure;int fd;} Bogi23Reader;
int bogi23_open(Bogi23Reader*,const char*);
void bogi23_close(Bogi23Reader*);
#endif
