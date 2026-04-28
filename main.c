#include <netinet/ip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <netinet/ip_icmp.h>
#include <sys/time.h>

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


int dns_resolve_and_create_socket(char *hostname, struct addrinfo **peer_address){
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = 0;

  if (getaddrinfo(hostname,0,&hints,peer_address)){
    printf("getaddrinfo() failed. (%d)",errno);
    exit(1);
  }

  // create socket for raw icmp packets
  int socket_peer = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (socket_peer < 0) {
    printf("socket() failed. (%d)\n", errno);
    freeaddrinfo(*peer_address);
    exit(1);
  }

  return socket_peer;
}


int main(int argc, char *argv[])
{
  if (argc < 2) {
    printf("Usage: ./ft_ping hostname\n");
    return 1;
  }
  
  struct addrinfo *peer_address;
  int socket_peer = dns_resolve_and_create_socket(argv[1], &peer_address);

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

  char *payload = (char *)icmp + sizeof(struct icmphdr);
  for (int i = 0; i < 56 ; i++)
    payload[i] = 'a' + (i % 26);

  //add timestamp in payload
  struct timeval tv;
  gettimeofday(&tv, 0);
  memcpy(payload, &tv, sizeof(tv));

  icmp->checksum = calculate_checksum(icmp, 64);

  //send packet
  int bytes_sent = sendto(socket_peer, packet, 64, 0, peer_address->ai_addr, peer_address->ai_addrlen);
  if (bytes_sent < 0){
    printf("sendto() failed. (%d)", errno);
    freeaddrinfo(peer_address);
    exit(1);
  }

  //reads
  fd_set reads;
  FD_ZERO(&reads);
  FD_SET(socket_peer, &reads);
  struct timeval timeout;
  timeout.tv_sec = 1;
  timeout.tv_usec = 0;

  if (select(socket_peer + 1,&reads, 0, 0, &timeout) < 0){
    printf("select() failed. (%d)", errno);
    freeaddrinfo(peer_address);
    exit(1);
  }

  if (FD_ISSET(socket_peer, &reads)){
    char read[100];
    int bytes_received = recv(socket_peer,read,sizeof(read),0);
    if (bytes_received < 1) {
      printf("Connected closed.");
      freeaddrinfo(peer_address);
      exit(1);
    }
  
    //calcul rtt
    struct timeval *sent = (struct timeval *)(read + 28);
    struct timeval now;
    gettimeofday(&now, 0);
    double rtt = (now.tv_sec - sent->tv_sec) * 1000.0 + (now.tv_usec - sent->tv_usec) / 1000.0;

    //convert ip to be human readable.
    struct iphdr *ip = (struct iphdr *)read;
    char ip_addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, ip_addr, INET_ADDRSTRLEN);

    //ttl
    unsigned char ttl = ip->ttl;
    //seq
    unsigned short recv_seq = ntohs(*(unsigned short *)(read + 26));

    printf("%d bytes from %s: icmp_seq=%d ttl=%d time=%.2f ms\n", bytes_received - 20, ip_addr, recv_seq, ttl, rtt);

  }




  freeaddrinfo(peer_address);
  return 0;
}
