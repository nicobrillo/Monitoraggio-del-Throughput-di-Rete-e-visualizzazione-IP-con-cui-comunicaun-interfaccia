#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <net/if.h>
#include <stdbool.h>
#include <pwd.h>
#include "uthash.h"
#include <signal.h>   // per signal() e SIGINT

//cambaire struttura dati per memorizzare ip

//#define INTERFACE "enp0s3"
#define INTERVAL 1
char MIO_IP[INET_ADDRSTRLEN];

typedef struct { //definisco una struttura che inserisce al suo interno una stringa per l'ip e un decimale per inserire quanti byte ha utilizzato nell'istante di un secondo
    char ip[INET_ADDRSTRLEN];
    unsigned long bytes;
    int local; // vale 1 se il pacchetto ha il mio indirizzo IP nella sorgente o destinazione
    int ruolo;//vale 0 se è di input, 1 se di output e -1 se è di passaggio
    UT_hash_handle hh;
} ip_stat;

ip_stat *table = NULL; // dichiaro un array di strutture IP_STAT in modo da memorizzare gli ip in un array, SBAGLIATO (hanno posto limitato 100, accesso lento).
pcap_t *handle = NULL;
unsigned long byte_global = 0; //dichiaro la variabile globale byte_global che serve a immagazzinare i byte globali con cui viene calcolato il rate_global
struct timeval start_time;

// ------------------- PROTOTIPI -------------------
void get_local_ip(const char *interface); //funzione chimaat nel main a cui gli viene passata dalla linea di comando il nome dell'interfaccia, attraverso un meccanismo basato sulla socket riesce a recuperare l'indirizzo ip associato
void free_table(); //funzione che rilascia le risorse allocate per la tabella hash, dopo ogni secondo
int  drop_privileges(const char *username);//funzione che viene chiamata dopo aver avviato la sessione di cattura e imposttai i filtri BPF su essa, serve a evitare che succeda qualche casino sul computer e lo fa cambiando i privilegi da amministratore a utente normale
void sigproc(int sig);//cattura il segnale dato da cntrl+c, ovvero l'unico modo per terminare il programma, stampa una stringa e termina il programma
unsigned long read_bytes(const char *path);//funzione che dati i path per di rx_bytes e tx_bytes dell'interfaccia riesce a leggere il valore al loro interno e convertirlo in unsigned long
void update_ip(const char *ip_dst, unsigned long bytes, const char *ip_srg); //viene chiamata nella funzione packet_handler e ha il compito di aggiornare correttamente la tabella hash inserendo i nuovi ip, il numero di byte dei pacchetti arrivati con quelli ip al suo interno, se so no pcchetti locali e se sono di input/output o di passaggio sull'interfaccia
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);//riceve i pacchetti da pcap_dispatch e estrae gli ip srg e dst e la lunghezza del pacchetto, li manda a update_ip
void print_table();//stampa gli ip all'interno dell atabella
void print_stats(double throughput_global, double dt);// stampa i throughput e chiama la funzione print_table per stamapre la tabella



//---------------------RICERCA IP INTERFACCIA-----------------
void get_local_ip(const char *interface) {
    int fd;
    struct ifreq ifr;

    // apro un socket temporaneo (necessario per ioctl)
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("Errore apertura socket per IP");
        return;
    }

    //specifico quale interfaccia vogliamo interrogare
    ifr.ifr_addr.sa_family = AF_INET;
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);

    //Faccio la chiamata al sistema (ioctl) per ottenere l'IP
    if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
        //converto l'indirizzo binario in stringa
        struct sockaddr_in *ipaddr = (struct sockaddr_in *)&ifr.ifr_addr;
        inet_ntop(AF_INET, &ipaddr->sin_addr, MIO_IP, INET_ADDRSTRLEN);
        printf("Indirizzo IP di %s trovato: %s\n", interface, MIO_IP);
    } else {
        perror("Errore ioctl: impossibile trovare IP dell'interfaccia");
        strcpy(MIO_IP, "0.0.0.0");
    }

    close(fd); // Chiudiamo il socket temporaneo
}

//---------------------LIBERARE MEMORIA---------------
void free_table() {
    ip_stat *current, *tmp;
    HASH_ITER(hh, table, current, tmp) {//itero su teutte le chiavi 
        HASH_DEL(table, current);//elimino le chiavi
        free(current);//libero la memoria
    }
}

//------------------------drop dei privilegi per evitare danni-------------------------------

int drop_privileges(const char *username) {
  struct passwd *pw = getpwnam(username);
  if(pw != NULL) {
    if(setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) return -1;
    fprintf(stderr, "Sicurezza: utente cambiato in %s\n", username);
  }
  return 0;
}

sigproc Si attiva quando premi CTRL+C. Ferma il loop di cattura.
void sigproc(int sig) {
    fprintf(stderr, "Chiusura in corso...\n");
    if (handle) pcap_breakloop(handle); //fermo il loop di cattura avviato con pcap_open_live
    free_table();
    printf("----------FINE CATTURA----------\n");
    struct timeval end_time; //per calcolare quanto tempo è passato dall'inizio del programma
    gettimeofday(&end_time,NULL);
    long Tempo = (end_time.tv_sec  - start_time.tv_sec);
    printf("durata cattura[t = %ld]\n", Tempo);
    exit(0);
}

// ------------------- LETTURA BYTE TOTALI -------------------

unsigned long read_bytes(const char *path) {
    FILE *fp = fopen(path, "r"); // accedo alla variabile rx_bytes e tx_bytes solo in lettura (obbligatorio, perchè non sono modificabili)
    if (!fp) { // senon si apre perchè o la scheda di rete non esite o il percorso non esiste fp = 0 
        perror("Errore apertura file");
        exit(1);
    }
    unsigned long value;
    fscanf(fp, "%lu", &value); // leggo nel "file" attraverso la system call read il primo decimale unsigned che trovo e lo salvo su value (gli ho passato il puntatore)
    fclose(fp);
    return value; //ritorno il numero di bytes letti sotto forma di unsigned long
}

// ------------------- AGGREGAZIONE IP -------------------

void update_ip(const char *ip_dst, unsigned long bytes, const char *ip_srg) {
    ip_stat *s = NULL;
    if ((strcmp(ip_dst, MIO_IP) == 0) || (strcmp(ip_srg, MIO_IP) == 0)){//se il pacchetto contiene il mio ip da qualche parte allora....
        if(strcmp(ip_dst, MIO_IP) == 0){//se il mio ip è quello dst...
            //allora aggiorno solo mettendoci quello srg
            HASH_FIND_STR(table, ip_srg, s);
            if (s == NULL) {
                // non esiste, lo creo
                s = malloc(sizeof(ip_stat));
                strcpy(s->ip, ip_srg);
                s->bytes = 0;
                HASH_ADD_STR(table, ip, s);
            } //se non è all'interno della tabella lo aggiungo sommando i suoi byte e inserendo il fatto che è locale e inserisco output
            // aggiorna byte
            s->bytes += bytes;
            byte_global+= bytes; 
            s->local = 1; //è locale ( ip dst o srg uguale all'interfaccia)
            s->ruolo = 0; //è pacchetto input, entrante dalla mia scheda di rete
        }else{//se il mio ip è quello sorgente
            //allora aggiorno inserendo solo quello dst
            HASH_FIND_STR(table, ip_dst, s);
            if (s == NULL) {
                // non esiste → crealo
                s = malloc(sizeof(ip_stat));
                strcpy(s->ip, ip_dst);
                s->bytes = 0;

                HASH_ADD_STR(table, ip, s);
            } //se non è all'interno della tabella lo aggiungo sommando i suoi byte e inserendo il fatto che è locale e inserisco output
            // aggiorna byte
            s->bytes += bytes;
            byte_global += bytes; 
            s->local = 1; //è locale ( ip dest o srg uguale all'interfaccia)
            s->ruolo = 1; //è pacchetto output, uscente dalla mia scheda di rete
        }
    }else{ // se è un pacchetto che non ha l'IP dell'interfaccia ne nella srg e ne nella dst...
            HASH_FIND_STR(table, ip_srg, s);
            if (s == NULL) {
                // non esiste → crealo
                s = malloc(sizeof(ip_stat));
                strcpy(s->ip, ip_srg);
                s->bytes = 0;
                HASH_ADD_STR(table, ip, s);
                s->bytes += bytes; //aggiungo i byte del pacchetto per l'output
                s->local = 0; //non è locale
                s->ruolo = -1;//è di passaggio/ontrollo
            }
            HASH_FIND_STR(table, ip_dst, s);
            if (s == NULL) {
                // non esiste → crealo
                s = malloc(sizeof(ip_stat));
                strcpy(s->ip, ip_dst);
                s->bytes = 0;
                HASH_ADD_STR(table, ip, s);
                s->bytes += bytes; //aggiungo i bytes del pacchetto per l'output
                s->local = 0; //non è locale
                s->ruolo = -1;//è di passaggio/ontrollo
            }
            byte_global += bytes; // per calolare il thrpughput globale
    }
}

// ------------------- LIBPCAP HANDLER -------------------

void packet_handler(u_char *args, //corrisponde al puntatore dei parametri estra che in questo caso non ci sono (NULL)
                    const struct pcap_pkthdr *header, //struttura che contiene ts: timestamp ( quando arrivato), caplen: lunghezza catturata del pacchetto, len: lunghezza reale del pacchetto
                    const u_char *packet) {// puntatore al pacchetto(array di byte)

    struct ip *ip_hdr = (struct ip *)(packet + 14); // sommo 14 al puntatore packet per saltare il MAC destinazione, MAC sorgente e tipo di ip ( HEADER ETHERNET)
                                                    //visto che sarebbe di tipo u_char lo trasformo in una struttura ip in modo da esplorare al suo interno tutte le sezioni del pacchetto 
    char src[INET_ADDRSTRLEN];                                              
    char dst[INET_ADDRSTRLEN]; //array di carattri per contenere l'ip appena trovato + /0(server per far capire che è finito l'ip), la costante è pari a 16
    inet_ntop(AF_INET, &(ip_hdr->ip_dst), dst, INET_ADDRSTRLEN); //serve per convertire l'indirzzo dal formato ip al formato stringa
                                                                //AF_INET indica che gli dò ipV4 (AF_INET6 per ipV6),  puntatore hai 4 byte relativi all'ip destinazione scritto nel pacchetto, il buffer, comunica alla funzione quando è grande il buffer per non andare in overflow nella scrittura 
    inet_ntop(AF_INET, &(ip_hdr->ip_src), src, INET_ADDRSTRLEN); //tarsformo anche l'ipsorgente dei pacchetti                                                        
    update_ip(src, header->len, dst); //inserisco nella struttura sia l'ip sorgente che destinazione
}

// ------------------- STANPA TABELLA -------------------
void print_table() {
    ip_stat *s;
    for (s = table; s != NULL; s = s->hh.next) {
        if(s->local == 1){
            if(s->ruolo == 1){
                printf("[loc/OUT] %s -> %lu B\n", s->ip, s->bytes);
            }else{
                printf("[loc/IN] %s -> %lu B\n", s->ip, s->bytes);
            }
        }else{
            printf("[glb/[contrl/passg]] %s -> %lu B\n", s->ip, s->bytes);
        }
    }
}

// ------------------- STAMPA OUTPUT -------------------

void print_stats(double throughput_global, double dt) {
    //calcolo il throughput globale  e stapo tutto
    struct timeval end_time; //per calcolare quanto tempo è passato dall'inizio del programma
    double rate_global = byte_global/dt;
    gettimeofday(&end_time,NULL); //serve per caloclare il tempo in cui siamo
    long Tempo = (end_time.tv_sec  - start_time.tv_sec);
    printf("\n[t = %ld]-----------------------------\n", Tempo);
    printf("Throughput globale: %.2f B/s\n", rate_global);
    printf("Throughput locale: %.2f B/s\n", throughput_global);//sono invertiti perchè leggendo le variabili rx e tx leggo esattamente il rate dei pacchetti arrivato o spediti direttamente sulla/dalla mia scheda di rete.
    //printf("byte_local per debug %lu\n", byte_local);
    //printf("dt = %.3f\n", dt);
    printf("IP attivi:\n");
    print_table();

    //resete per l'intervallo successivo
    free_table();
    byte_global = 0;

}



// ------------------- MAIN -------------------

int main(int argc, char *argv[]) {

    if (argc < 2) {//controllo aggiuntivo sulla linea di comando
        fprintf(stderr, "Uso: %s <interfaccia>\n", argv[0]);
        fprintf(stderr, "Esempio: %s enp0s3\n", argv[0]);
        return 1;
    }

    char *interface = argv[1];//l'interfaccia

    signal(SIGINT, sigproc); //ergistro il segnale contrl +c
    char errbuf[PCAP_ERRBUF_SIZE];
    char path[256], path_output[256];

    gettimeofday(&start_time, NULL); //prendo la data da quando ho avviato il programma

    sprintf(path,        "/sys/class/net/%s/statistics/rx_bytes", interface); //percorso per leggere i byte ricevuti dalla mi ainterfaccia da quando è in uso

    sprintf(path_output, "/sys/class/net/%s/statistics/tx_bytes", interface);//percorso per leggere i bytes inviati dalla mia scheda di rete da quando è in uso

    get_local_ip(interface);//trovo l'ip della mia interfaccia

    //apro la sessione pcap di cattura pacchetti
    handle = pcap_open_live(interface, BUFSIZ, 1, 1000, errbuf); // aprire una sessione di cattura sull'interfaccia in modalità promiscua, quindi cattura pacchetti passanti sulla scheda di rete, non solo quelli indirizzati a me o inviati
    //se non funziona                                                  
    if (!handle) { fprintf(stderr, "Errore pcap: %s\n", errbuf); return 1; }

    struct bpf_program fp;
    pcap_compile(handle, &fp, "ip", 1, PCAP_NETMASK_UNKNOWN); //trasforma il codice macchina in codice normale che deve essere applicato a una sessioendi cattura ( filtri BPF)
    pcap_setfilter(handle, &fp); //imposti il filtro sulla sessione
    drop_privileges("nobody"); //rilascia i privilegi per non fare danni

    unsigned long prev_input        = read_bytes(path);
    unsigned long prev_output = read_bytes(path_output);
    struct timeval t1, t2;
    gettimeofday(&t1, NULL); //salva la data di inizio 

    while (true) {
        // Raccoglie pacchetti per ~INTERVAL secondi
        // tramite tante chiamate brevi da 100ms ciascuna
        struct timeval now;
        do {
            pcap_dispatch(handle, -1, packet_handler, NULL); // prende la sessioen di cattura, mette -1 perchè deve processare tutti i acchetti presenti nel buffer chiamando su ogni pacchetto la funzione packet_handler.
            //           handle processa tutti i pacchetti disponibili ORA
            gettimeofday(&now, NULL);
        } while (((now.tv_sec - t1.tv_sec) * 1000000 + (now.tv_usec - t1.tv_usec)) < (INTERVAL * 1000000)); // ciclo che si esegue almeno una volta e ad ogni giro controlla se è passato un secondo
        //quando è passato un secondo calcolo il throughput globale e poi quello locale nella funzione di stampa e poi riparto con il secondo successivo

        unsigned long curr_input        = read_bytes(path);
        unsigned long curr_output = read_bytes(path_output);
        gettimeofday(&t2, NULL);

        double dt = (t2.tv_sec  - t1.tv_sec) +
                    (t2.tv_usec - t1.tv_usec) / 1e6;

        double throughput_global = ((curr_input - prev_input) + (curr_output - prev_output)) / dt;
        //printf("dt = %.6f\n", dt);
        //printf("t1 = %ld.%06ld\n", t1.tv_sec, t1.tv_usec);       ///per il debug
        //printf("t2 = %ld.%06ld\n", t2.tv_sec, t2.tv_usec);
        print_stats(throughput_global, dt);

        prev_input       = curr_input;
        prev_output = curr_output;
        t1          = t2;
    }

    pcap_close(handle);//chiudo la sessione anche se è infinita
    return 0;
}

