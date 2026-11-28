#include <stdio.h>
#include <string.h>
#include <stdint.h>

static unsigned char message_buffer[64] = {0};
static unsigned int hash[8] = {0};
static unsigned int T[64] = {0};

static unsigned int rotate_left(unsigned int a, unsigned int k)
{
    k = k % 32;
    return ((a << k) | (a >> (32 - k))) & 0xFFFFFFFFU;
}

static void init_T(void)
{
    int i;
    for (i = 0; i < 16; i++)
    {
        T[i] = 0x79CC4519U;
    }
    for (i = 16; i < 64; i++)
    {
        T[i] = 0x7A879D8AU;
    }
}

static unsigned int FF(unsigned int X, unsigned int Y, unsigned int Z, unsigned int j)
{
    if (j < 16)
    {
        return (X ^ Y ^ Z) & 0xFFFFFFFFU;
    }
    return ((X & Y) | (X & Z) | (Y & Z)) & 0xFFFFFFFFU;
}

static unsigned int GG(unsigned int X, unsigned int Y, unsigned int Z, unsigned int j)
{
    if (j < 16)
    {
        return (X ^ Y ^ Z) & 0xFFFFFFFFU;
    }
    return ((X & Y) | ((~X) & Z)) & 0xFFFFFFFFU;
}

#define P_0(X) (((X) ^ rotate_left((X), 9) ^ rotate_left((X), 17)) & 0xFFFFFFFFU)
#define P_1(X) (((X) ^ rotate_left((X), 15) ^ rotate_left((X), 23)) & 0xFFFFFFFFU)

static void CF(const unsigned char *arr)
{
    unsigned int W[68];
    unsigned int W_1[64];
    unsigned int j;
    unsigned int A, B, C, D, E, F, G, H;
    unsigned int SS1, SS2, TT1, TT2;

    for (j = 0; j < 16; j++)
    {
        W[j] = ((unsigned int)arr[j * 4] << 24) |
               ((unsigned int)arr[j * 4 + 1] << 16) |
               ((unsigned int)arr[j * 4 + 2] << 8) |
               ((unsigned int)arr[j * 4 + 3]);
    }

    for (j = 16; j < 68; j++)
    {
        W[j] = P_1(W[j - 16] ^ W[j - 9] ^ rotate_left(W[j - 3], 15)) ^
               rotate_left(W[j - 13], 7) ^
               W[j - 6];
    }

    for (j = 0; j < 64; j++)
    {
        W_1[j] = W[j] ^ W[j + 4];
    }

    A = hash[0];
    B = hash[1];
    C = hash[2];
    D = hash[3];
    E = hash[4];
    F = hash[5];
    G = hash[6];
    H = hash[7];

    for (j = 0; j < 64; j++)
    {
        SS1 = rotate_left((rotate_left(A, 12) + E + rotate_left(T[j], j)) & 0xFFFFFFFFU, 7);
        SS2 = (SS1 ^ rotate_left(A, 12)) & 0xFFFFFFFFU;
        TT1 = (FF(A, B, C, j) + D + SS2 + W_1[j]) & 0xFFFFFFFFU;
        TT2 = (GG(E, F, G, j) + H + SS1 + W[j]) & 0xFFFFFFFFU;

        D = C;
        C = rotate_left(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = rotate_left(F, 19);
        F = E;
        E = P_0(TT2);
    }

    hash[0] = (hash[0] ^ A) & 0xFFFFFFFFU;
    hash[1] = (hash[1] ^ B) & 0xFFFFFFFFU;
    hash[2] = (hash[2] ^ C) & 0xFFFFFFFFU;
    hash[3] = (hash[3] ^ D) & 0xFFFFFFFFU;
    hash[4] = (hash[4] ^ E) & 0xFFFFFFFFU;
    hash[5] = (hash[5] ^ F) & 0xFFFFFFFFU;
    hash[6] = (hash[6] ^ G) & 0xFFFFFFFFU;
    hash[7] = (hash[7] ^ H) & 0xFFFFFFFFU;
}

static void SM3_Init(void)
{
    init_T();
    hash[0] = 0x7380166FU;
    hash[1] = 0x4914B2B9U;
    hash[2] = 0x172442D7U;
    hash[3] = 0xDA8A0600U;
    hash[4] = 0xA96F30BCU;
    hash[5] = 0x163138AAU;
    hash[6] = 0xE38DEE4DU;
    hash[7] = 0xB0FB0E4EU;
}

static void Block(const unsigned char *msg, unsigned int msglen)
{
    unsigned int i;
    unsigned int left = 0;
    unsigned long long total = (unsigned long long)msglen * 8ULL;
    unsigned int blocks = msglen / 64U;

    for (i = 0; i < blocks; i++)
    {
        memcpy(message_buffer, msg + (i * 64U), 64U);
        CF(message_buffer);
    }

    left = msglen % 64U;
    memset(message_buffer, 0, 64U);

    if (left > 0)
    {
        memcpy(message_buffer, msg + (blocks * 64U), left);
    }

    message_buffer[left] = 0x80U;

    if (left <= 55U)
    {
        for (i = 0; i < 8U; i++)
        {
            message_buffer[56U + i] = (unsigned char)((total >> (56U - i * 8U)) & 0xFFULL);
        }
        CF(message_buffer);
    }
    else
    {
        CF(message_buffer);
        memset(message_buffer, 0, 64U);
        for (i = 0; i < 8U; i++)
        {
            message_buffer[56U + i] = (unsigned char)((total >> (56U - i * 8U)) & 0xFFULL);
        }
        CF(message_buffer);
    }
}

static void out_hex(void)
{
    unsigned int i;
    for (i = 0; i < 8U; i++)
    {
        printf("%08x ", hash[i]);
    }
    printf("\n");
}

static void intToString(unsigned char *out_hash)
{
    unsigned int i;
    for (i = 0; i < 8U; i++)
    {
        out_hash[i * 4U]      = (unsigned char)((hash[i] >> 24) & 0xFFU);
        out_hash[i * 4U + 1U] = (unsigned char)((hash[i] >> 16) & 0xFFU);
        out_hash[i * 4U + 2U] = (unsigned char)((hash[i] >> 8) & 0xFFU);
        out_hash[i * 4U + 3U] = (unsigned char)(hash[i] & 0xFFU);
    }

    printf("Hash bytes: ");
    for (i = 0; i < 32U; i++)
    {
        printf("%02x", out_hash[i]);
    }
    printf("\n");
}

static int SM3(const unsigned char *msg, unsigned int msglen, unsigned char *out_hash)
{
    SM3_Init();
    Block(msg, msglen);
    out_hex();
    intToString(out_hash);
    return 1;
}

int main(void)
{
    unsigned char test_msg[] = "abc";
    unsigned char output[32];

    printf("Testing SM3 with message 'abc':\n");
    SM3(test_msg, (unsigned int)strlen((const char *)test_msg), output);

    return 0;
}
