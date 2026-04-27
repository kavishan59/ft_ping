#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <netinet/ip_icmp.h>


int calculate_checksum(void *addr, int length){
  unsigned long sum = 0;
  unsigned short *ptr = addr;

  while (length > 1) {
    sum += *ptr++;
    length -= 2;
  }

  if (length > 0){
    sum += *(unsigned char *)ptr;
  }

  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);

  return ~sum;
}


int main(int argc, char *argv[])
{
  if (argc < 2) {
    printf("Usage: ./ft_ping hostname\n");
    return 1;
  }
  
  // dns lookup  from hostname
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = SOCK_RAW;
  struct addrinfo *peer_address;

  if (getaddrinfo(argv[1],0,&hints,&peer_address)){
    printf("getaddrinfo() failed. (%d)",errno);
    exit(1);
  }

  // create socket for raw icmp packets
  int socket_peer = socket(peer_address->ai_family, peer_address->ai_socktype, IPPROTO_ICMP);
  if (socket_peer < 0) {
    printf("socket() failed. (%d)\n", errno);
    freeaddrinfo(peer_address);
    exit(1);
  }

  //create imcp packets

  char packet[4096];
  memset(packet, 0, sizeof(packet));
  struct icmphdr *icmp = (struct icmphdr *)packet;
  int seq = 0;

  icmp->type = ICMP_ECHO;
  icmp->code = 0;
  icmp->un.echo.id = htons(getpid());
  icmp->un.echo.sequence = htons(seq++);
  icmp->checksum = 0;
  icmp->checksum = calculate_checksum(icmp, 8);

  
  //send packet
  int bytes_sent = sendto(socket_peer, packet, 28, 0, peer_address->ai_addr, peer_address->ai_addrlen);
  if (bytes_sent < 0){
    printf("sendto() failed. (%d)", errno);
    freeaddrinfo(peer_address);
    exit(1);
  }



  freeaddrinfo(peer_address);
  return 0;
}
