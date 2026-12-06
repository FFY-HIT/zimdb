/* Compatibility surface only; all record reads use the current ZIMDNS1 bridge. */
#include "bogi23_export.h"
#include "zr_bridge.h"
#include <ldns/ldns.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
static uint32_t be32(const unsigned char* p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static int namesort(const void* a,const void* b){ldns_rdf* x=ldns_dname_new_frm_str(*(const char* const*)a);ldns_rdf* y=ldns_dname_new_frm_str(*(const char* const*)b);int r=ldns_dname_compare(x,y);ldns_rdf_deep_free(x);ldns_rdf_deep_free(y);return r;}
int bogi23_open(Bogi23Reader* r,const char* path){
 memset(r,0,sizeof(*r));r->handle=zr_open(path);if(!r->handle)return -1;r->origin=strdup(zr_origin(r->handle));
 size_t n=0;unsigned char* data=zr_all(r->handle,&n);if(!data)return -1;
 for(size_t at=0;at<n;){if(n-at<4){zr_free(data);return -1;}uint32_t len=be32(data+at);at+=4;if(len>n-at){zr_free(data);return -1;}size_t pos=0;ldns_rr* rr=NULL;
  if(ldns_wire2rr(&rr,data+at,len,&pos,LDNS_SECTION_ANSWER)!=LDNS_STATUS_OK){zr_free(data);return -1;}at+=len;
  char* owner=ldns_rdf2str(ldns_rr_owner(rr));
  if(ldns_rr_get_type(rr)==LDNS_RR_TYPE_NSEC){r->nsec_owners=realloc(r->nsec_owners,(r->nsec_count+1)*sizeof(char*));r->nsec_owners[r->nsec_count++]=strdup(owner);}
  if(ldns_rr_get_type(rr)==LDNS_RR_TYPE_RRSIG&&!strcasecmp(owner,r->origin)&&ldns_rdf2native_int16(ldns_rr_rdf(rr,0))==LDNS_RR_TYPE_SOA)r->secure=1;
  ldns_rr_free(rr);r->owners=realloc(r->owners,(r->owner_count+1)*sizeof(char*));r->owners[r->owner_count++]=owner;
 }
 zr_free(data);qsort(r->owners,r->owner_count,sizeof(char*),namesort);size_t count=0;
 for(size_t i=0;i<r->owner_count;i++){if(count&&strcasecmp(r->owners[count-1],r->owners[i])==0)free(r->owners[i]);else r->owners[count++]=r->owners[i];}r->owner_count=count;qsort(r->nsec_owners,r->nsec_count,sizeof(char*),namesort);return 0;
}
void bogi23_close(Bogi23Reader* r){if(r->handle)zr_close(r->handle);for(size_t i=0;i<r->owner_count;i++)free(r->owners[i]);for(size_t i=0;i<r->nsec_count;i++)free(r->nsec_owners[i]);free(r->nsec_owners);free(r->owners);free(r->origin);memset(r,0,sizeof(*r));}
int bogi23_trace_begin(Bogi23Reader* r){(void)r;return 0;}
void bogi23_trace_end(Bogi23Reader* r){(void)r;}
int bogi23_node_exists(Bogi23Reader* r,const char* name,int* exists){int state=0;size_t size=0;void* data=zr_lookup(r->handle,name,0,&state,&size);if(!data)return -1;zr_free(data);*exists=state!=0;return 0;}
void bogi23_free_group(Bogi23Reader* r,Bogi23OwnerGroup* g){(void)r;for(size_t i=0;i<g->count;i++){Bogi23RRset* s=&g->sets[i];free(s->owner);free(s->source_owner);free(s->rrtype);for(size_t j=0;j<s->rdata_count;j++)free(s->rdatas[j]);free(s->rdatas);}free(g->owner);memset(g,0,sizeof(*g));}
int bogi23_lookup_group(Bogi23Reader* r,const char* name,Bogi23OwnerGroup* g,int* found){
 memset(g,0,sizeof(*g));*found=0;size_t size=0;int state=0;unsigned char* data=zr_lookup(r->handle,name,0,&state,&size);if(!data)return -1;
 if(state!=1){zr_free(data);return 0;}g->owner=strdup(name);*found=1;
 for(size_t at=0;at<size;){if(size-at<4)goto bad;uint32_t len=be32(data+at);at+=4;if(len>size-at)goto bad;size_t pos=0;ldns_rr* rr=NULL;
  if(ldns_wire2rr(&rr,data+at,len,&pos,LDNS_SECTION_ANSWER)!=LDNS_STATUS_OK)goto bad;at+=len;
  char* typ=ldns_rr_type2str(ldns_rr_get_type(rr));size_t slot=0;uint16_t covers=ldns_rr_get_type(rr)==LDNS_RR_TYPE_RRSIG?ldns_rdf2native_int16(ldns_rr_rdf(rr,0)):0;
  while(slot<g->count&&(strcmp(g->sets[slot].rrtype,typ)||g->sets[slot].covers!=covers))slot++;
  if(slot==g->count){if(slot>=ZIR3_NTYPES_MAX){free(typ);ldns_rr_free(rr);goto bad;}g->count++;Bogi23RRset* s=&g->sets[slot];s->owner=strdup(name);s->source_owner=strdup(name);s->rrtype=typ;s->covers=covers;s->ttl=s->source_ttl=ldns_rr_ttl(rr);}else free(typ);
  Bogi23RRset* s=&g->sets[slot];if(ldns_rr_ttl(rr)<s->ttl)s->ttl=ldns_rr_ttl(rr);
  ldns_buffer* buf=ldns_buffer_new(65536);for(size_t k=0;k<ldns_rr_rd_count(rr);k++){if(k)ldns_buffer_printf(buf," ");ldns_rdf2buffer_str(buf,ldns_rr_rdf(rr,k));}ldns_buffer_write_u8(buf,0);
  char* text=strdup((const char*)ldns_buffer_begin(buf));ldns_buffer_free(buf);ldns_rr_free(rr);
  int duplicate=0;for(size_t k=0;k<s->rdata_count;k++)if(!strcmp(text,s->rdatas[k]))duplicate=1;
  if(duplicate)free(text);else{s->rdatas=realloc(s->rdatas,(s->rdata_count+1)*sizeof(char*));s->rdatas[s->rdata_count++]=text;}
 }
 zr_free(data);return 0;
bad:zr_free(data);bogi23_free_group(r,g);*found=0;return -1;
}
int bogi23_foreach_owner(Bogi23Reader* r,bogi23_owner_cb cb,void* arg){for(size_t i=0;i<r->owner_count;i++){Bogi23OwnerGroup g;int found=0;if(bogi23_lookup_group(r,r->owners[i],&g,&found))return -1;if(found){int ret=cb(r,&g,arg);bogi23_free_group(r,&g);if(ret)return ret;}}return 0;}
