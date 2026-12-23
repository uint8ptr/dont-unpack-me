#include <windows.h>
#include <stdint.h>
#define f func

uint8_t flag_e[28], flag_d[28];
uint32_t key;

uint8_t *func;
void *dll;

void EasterEgg() {
    MessageBoxA(NULL, "I told you not to unpack me...\nNow look what you've done!", "", MB_OK);
    ExitProcess(0);
}

uint32_t crc32(uint8_t *data, uint32_t size) {
    uint8_t *end = data + size;
    uint32_t r = ~0;

    while (data < end) {
        r ^= *data++;

        for (size_t i = 0; i < 8; i++) {
            uint32_t t = ~((r & 1) - 1);
            r = (r >> 1) ^ (0xEDB88320 & t);
        }
    }

    return ~r;
}

void rc4(uint8_t *key, uint64_t klen, uint8_t *txt_in, uint64_t tlen, uint8_t *txt_out) {
    uint8_t S[256];
    uint64_t i, j = 0;
    uint8_t tmp;

    // KSA
    for (i = 0; i < 256; i++)
        S[i] = i;

    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % klen]) & 0xff;
        tmp = S[i];
        S[i]= S[j];
        S[j] = tmp;
    }

    // PRGA
    j = 0;

    for (uint64_t n = 0; n < tlen; n++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;

        tmp = S[i];
        S[i]= S[j];
        S[j] = tmp;

        uint32_t rnd = S[(S[i] + S[j]) & 0xff];
        txt_out[n] = rnd ^ txt_in[n];
    }
}

// Change the placeholders to the address of EasterEgg()
void main() {
    ((void(*)()) 0xAAAAAAAAAAAAAAAA)(); // LoadDll()
    ((void(*)(const uint8_t *)) 0xBBBBBBBBBBBBBBBB)( // LoadFunctionPtr()
        "\xd8\x2d\x13\xfc\x03\xef\x00\xd9\x42\x23\xdf\xa3\x09\x53\x0b\xbd\x9e\x5b\x3d"
    );

    if ( !((boolean(*)(DWORD)) 0xCCCCCCCCCCCCCCCC)(0x00180009) ) { // CheckVersion()
        MessageBoxA(NULL, "Not there yet!", "", MB_OK);
        return;
    }

    if (func == NULL) {
        MessageBoxA(NULL, "Not there yet!", "", MB_OK);
        return;
    }

    key = crc32((uint8_t *) func, 0x250);

    ((void(*)()) 0xDDDDDDDDDDDDDDDD)(); // MakeFlag()
    rc4((uint8_t *) &key, 4, flag_e, 28, flag_d);

    if (*((uint32_t *) flag_d) != 0x63616862) { // "bhac"
        MessageBoxA(NULL, "Not there yet!", "", MB_OK);
    } else {
        MessageBoxA(NULL, (LPCSTR) flag_d, "", MB_OK);
    }
}