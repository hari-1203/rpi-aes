#include "pico/rand.h"
#include "pico/sha256.h"
#include "pico/stdlib.h"

#include <hardware/gpio.h>
#include <hardware/sha256.h>
#include <hardware/sync.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BLOCK_SIZE 16
#define NUM_BLOCKS 1
#define DATA_LEN (BLOCK_SIZE * NUM_BLOCKS)
#define SEED_LEN 24
#define TRIGGER_PIN 10
#define FULL_TRIGGER 14

static uint8_t seed[SEED_LEN] = {0};
static uint32_t counter = 0;

// challenge AES uses 32-byte IV-related buffers and a 32-byte work buffer
static uint8_t iv_public[32];
static uint8_t iv_salt[32];
static uint8_t workbuf[32];
static uint8_t scratch_backup[2048];

static uint8_t key4way[128] =
    "\x80\x45\x56\xa0\x99\xec\x54\xe7\xf0\xb5\x09\xcc\x65\x40\x27\xf5\x87\xf7"
    "\x77\xa6\x26\x57\x9d\xc4\xe4\x5a\xb1\x73\x7e\x15\xae\x9a\x17\x86\x1b\x04"
    "\x77\xed\x6a\x25\x48\xe4\x79\xe5\xb0\xed\xa2\x35\x3a\xf3\xa0\x82\xca\x39"
    "\xc1\x49\x80\xff\x7c\x41\x80\x34\x60\x6f\x1e\xa5\xb2\x19\x6e\xa2\xa5\x55"
    "\x7a\xd5\x87\xbf\xe4\xbb\x2b\xe5\x31\x78\x80\x1e\x76\xe9\x58\x7a\x10\x36"
    "\xea\x50\x86\x27\x59\x22\x4b\xd8\x9d\x71\x26\x6b\xd2\x7b\x3c\x13\x65\xa9"
    "\xee\x56\xbd\x4e\x2b\xae\xe2\x30\xb9\x59\xe4\xe8\xdb\x49\xb0\x3c\x3d\x1b"
    "\x70\xfc";

extern void decrypt(uint8_t *key4way, uint8_t *IV_OTPsalt, uint8_t *IV_public,
                    uint8_t (*buf)[32], int nblk);

static void readuart(uint8_t *destination, size_t length) {
  for (size_t i = 0; i < length; i++) {
    destination[i] = (uint8_t)getchar();
  }
}

static void sha256_hw_hash(const uint8_t *data, size_t len,
                           sha256_result_t *out) {
  pico_sha256_state_t state;
  int rc = pico_sha256_start_blocking(&state, SHA256_BIG_ENDIAN, true);
  hard_assert(rc == PICO_OK);
  pico_sha256_update_blocking(&state, data, len);
  pico_sha256_finish(&state, out);
}

static void set_sha_input(uint8_t *buf, size_t len, const uint8_t *seed,
                          uint32_t counter) {
  memset(buf, 0, len);
  memcpy(buf, seed, SEED_LEN);

  // match your base structure: seed || counter (big-endian) inside 32-byte
  // input
  int n = (int)len - SEED_LEN - 1;
  for (int i = n; i >= 0; i--) {
    buf[SEED_LEN + (n - i)] = (counter >> (i * 8)) & 0xFF;
  }
}

void encode_4way(uint32_t *key, uint32_t *key4way) {

  uint32_t k;
  uint32_t share[4];

  for (int i = 0; i < 8; i++) {
    k = key[i];
    share[0] = get_rand_32();
    share[1] = get_rand_32();
    share[2] = get_rand_32();
    share[3] = k ^ share[0] ^ share[1] ^ share[2];

    for (int j = 0; j < 4; j++) {
      key4way[4 * i + j] = share[j];
    }
  }
}

#define TARGET_ROUND 1

static uint8_t current_round = 1;
static bool trigger_state = false;

void trigger_up(void) {
  // if (current_byte % 16 == 0) {
  //   printf("Current_round = %d\n", current_round);
  // }
  if (current_round == TARGET_ROUND) {
    gpio_put(TRIGGER_PIN, true);
    trigger_state = true;
  }
  current_round = current_round + 1;
}

void trigger_down(void) {
  if (trigger_state == true) {
    trigger_state = false;
    gpio_put(TRIGGER_PIN, false);
  }
}

void print_bytestring(const uint8_t *buffer, size_t length) {
  for (size_t i = 0; i < length; i++) {
    printf("%02x", buffer[i]);
  }

  printf(" ");
}

void decrypt_single_pt(uint8_t *key4way) {
  uint8_t sha_in[32];
  sha256_result_t digest;

  uint32_t scratch_addr = 0x20081000;
  uint32_t *scratch_ptr = (uint32_t *)scratch_addr;

  set_sha_input(sha_in, sizeof(sha_in), seed, counter);
  counter++;

  sha256_hw_hash(sha_in, sizeof(sha_in), &digest);

  memcpy(scratch_ptr, scratch_backup, 2048);
  memset(iv_public, 0, sizeof(iv_public));
  memset(iv_salt, 0, sizeof(iv_salt));
  memset(workbuf, 0, sizeof(workbuf));

  memcpy(iv_public, &digest.bytes[0], 16);
  memcpy(workbuf, &digest.bytes[16], 16);

  current_round = 1;

  uint32_t irq_state = save_and_disable_interrupts();
  gpio_put(FULL_TRIGGER, true);
  decrypt(key4way, iv_salt, iv_public, (uint8_t (*)[32])workbuf, 1);
  gpio_put(FULL_TRIGGER, false);
  restore_interrupts(irq_state);

  fwrite(workbuf, 1, 16, stdout);
  fflush(stdout);
}

int main(void) {
  stdio_init_all();
  sleep_ms(2000);

  uint32_t scratch_addr = 0x20081000;
  uint32_t *scratch_ptr = (uint32_t *)scratch_addr;

  // Backup scratch-memory
  memcpy(scratch_backup, scratch_ptr, 2048);

  gpio_init(TRIGGER_PIN);
  gpio_set_dir(TRIGGER_PIN, GPIO_OUT);
  gpio_put(TRIGGER_PIN, 0);

  gpio_init(FULL_TRIGGER);
  gpio_set_dir(FULL_TRIGGER, GPIO_OUT);
  gpio_put(FULL_TRIGGER, 0);

  while (true) {
    char cmd = getchar();

    if (cmd == 'S') {

      // set 24-byte seed
      printf("O");
      readuart(seed, SEED_LEN);
      counter = 0;
      printf("K");

    } else if (cmd == 'K') {

      uint8_t sha_in[32];
      sha256_result_t digest;

      set_sha_input(sha_in, sizeof(sha_in), seed, counter);
      counter++;

      sha256_hw_hash(sha_in, sizeof(sha_in), &digest);
      uint8_t random_key4way[128];

      encode_4way((uint32_t *)digest.bytes, (uint32_t *)key4way);

      fwrite(digest.bytes, 1, sizeof(digest.bytes), stdout);
      fwrite(key4way, 1, sizeof(key4way), stdout);
      fflush(stdout);

    } else if (cmd == 'P') {

      uint8_t sha_in[32];

      set_sha_input(sha_in, sizeof(sha_in), seed, counter);

      fwrite(sha_in, 1, sizeof(sha_in), stdout);
      fflush(stdout);

    } else if (cmd == 'E') {

      decrypt_single_pt(key4way);

    } else if (cmd == 'R') {

      uint8_t sha_in[32];
      sha256_result_t digest;

      set_sha_input(sha_in, sizeof(sha_in), seed, counter);
      counter++;

      sha256_hw_hash(sha_in, sizeof(sha_in), &digest);
      uint8_t random_key4way[128];

      encode_4way((uint32_t *)digest.bytes, (uint32_t *)random_key4way);

      decrypt_single_pt(random_key4way);
    }
  }
}
