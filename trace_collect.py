from tqdm import tqdm
import numpy as np
from Crypto.Cipher import AES
from Crypto.Util import Counter
from hashlib import sha256

import serial
import time
import vxi11
import struct
import random
import h5py


def set_seed(seed):

    global counter

    ser.read_all()
    ser.write(b'S')
    c = b''
    while (c != b'O'):
        c = ser.read_all()
    ser.write(seed)
    c = b''
    while (c != b'K'):
        c = ser.read_all()

    counter = 0


def fetch_seed():
    ser.read_all()
    ser.write(b'P')
    time.sleep(0.05)
    return ser.read_all()


def check_scope_resp(resp):
    timeout = 0

    while (1):
        scope.write("INR?")
        val = int(scope.read().strip().split()[-1])

        if (val & resp):
            return True

        timeout += 1
        if timeout > 1000:
            return True


def arm_scope():
    scope.write("ARM")
    scope.write("INR?")
    check_scope_resp(8192)


def read_trace():

    scope.write("C1:WF?")
    raw_data = scope.read_raw()
    trace = np.frombuffer(raw_data[371:-1], dtype=np.int16)

    return trace


def check_ct(iv, pt, ct, key):

    initial_value = int.from_bytes(iv, byteorder="big")
    ctr = Counter.new(128, initial_value=initial_value)

    cipher = AES.new(bytes(key), AES.MODE_CTR, counter=ctr)
    ciphertext = cipher.encrypt(pt)

    if (ciphertext == ct):
        return True

    return False


def collect_single_trace_random(key):

    global seed, counter

    while (1):
        arm_scope()
        ser.write(b'E')
        check_scope_resp(1)

        while (ser.in_waiting < 16):
            pass

        ct = ser.read_all()
        h = sha256(seed + struct.pack('>Q', counter)).digest()
        iv, pt = h[:16], h[16:]

        if (check_ct(iv, pt, ct, key) == True):
            counter += 1
            break
        else:
            ser.write(b'P')
            while (ser.in_waiting < 32):
                pass
            tmp = ser.read_all()
            seed = tmp[:24]
            counter = struct.unpack('>Q', tmp[24:])[0]

    trace = read_trace()

    iv = np.frombuffer(iv, dtype=np.uint8)
    pt = np.frombuffer(pt, dtype=np.uint8)
    ct = np.frombuffer(ct, dtype=np.uint8)

    return iv, pt, ct, trace


def generate_dataset(filename, batch_size, sample_size):

    BATCH_SIZE = batch_size
    TRACE_LEN = sample_size

    with h5py.File(filename, "w") as f:
        # Create empty, *extendible* datasets ---------------------------------
        f.create_dataset(
            "iv",
            shape=(0, 16),           # 0 rows now, grow later
            maxshape=(None, 16),
            dtype=np.uint8,
            chunks=(BATCH_SIZE, 16),  # good chunk size for appends
            compression="gzip", shuffle=True
        )
        f.create_dataset(
            "plaintext",
            shape=(0, 16),
            maxshape=(None, 16),
            dtype=np.uint8,
            chunks=(BATCH_SIZE, 16),
            compression="gzip", shuffle=True
        )
        f.create_dataset(
            "ciphertext",
            shape=(0, 16),
            maxshape=(None, 16),
            dtype=np.uint8,
            chunks=(BATCH_SIZE, 16),
            compression="gzip", shuffle=True
        )
        f.create_dataset(
            "trace",
            shape=(0, TRACE_LEN),
            maxshape=(None, TRACE_LEN),
            dtype=np.int16,
            chunks=(1, TRACE_LEN),    # each trace is one chunk
            compression="gzip", shuffle=True
        )

    f.close()


def append_batch(iv_batch, pt_batch, ct_batch, tr_batch, filename):
    """pt/ct:  (N,16)  uint8 ;  tr: (N, TRACE_LEN) int8"""
    n = iv_batch.shape[0]

    with h5py.File(filename, "a") as f:
        # Current number of stored traces
        old_rows = f["iv"].shape[0]
        new_rows = old_rows + n

        # Grow each dataset along axis-0
        for d in ("iv", "plaintext", "ciphertext", "trace"):
            f[d].resize((new_rows, *f[d].shape[1:]))

        # Write the new slice
        f["iv"][old_rows:new_rows, :] = iv_batch
        f["plaintext"][old_rows:new_rows, :] = pt_batch
        f["ciphertext"][old_rows:new_rows, :] = ct_batch
        f["trace"][old_rows:new_rows, :] = tr_batch

    f.close()


def capture_trace(key, count, batch_size, sample_size, filename='capture.h5'):

    global seed, counter

    iv_batch, pt_batch, ct_batch, trace_batch = [], [], [], []

    generate_dataset(filename, batch_size, sample_size)

    set_seed(seed)

    for i in tqdm(range(count)):
        if ((i != 0) and ((i % batch_size) == 0)):
            iv_batch = np.array(iv_batch)
            pt_batch = np.array(pt_batch)
            ct_batch = np.array(ct_batch)
            trace_batch = np.array(trace_batch)
            append_batch(iv_batch, pt_batch, ct_batch, trace_batch, filename)
            iv_batch, pt_batch, ct_batch, trace_batch = [], [], [], []

        iv, pt, ct, trace = collect_single_trace_random(key)
        iv_batch.append(iv)
        pt_batch.append(pt)
        ct_batch.append(ct)
        trace_batch.append(trace)

    iv_batch = np.array(iv_batch)
    pt_batch = np.array(pt_batch)
    ct_batch = np.array(ct_batch)
    trace_batch = np.array(trace_batch)
    append_batch(iv_batch, pt_batch, ct_batch, trace_batch, filename)

    return iv_batch, pt_batch, ct_batch, trace_batch


ser = serial.Serial(
    '/dev/serial/by-id/usb-FTDI_TTL-234X-3V3_FT9CIRQR-if00-port0', 115200)


SCOPE_IP = '10.97.176.197'
scope = vxi11.Instrument(f"TCPIP::{SCOPE_IP}::INSTR")
scope.write('CFMT DEF9,WORD,BIN')

# key = [0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
#        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
#        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
#        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4]

training_key = [140, 92, 44, 126, 59, 239, 245, 139, 152, 98, 170, 241, 240, 1, 125, 229,
                238, 105, 187, 22, 209, 128, 107, 22, 191, 246, 151, 237, 116, 165, 198, 24]

test_key = [207, 42, 151, 12, 157, 15, 238, 169, 0, 212, 180, 241, 243, 68, 35,
            233, 234, 202, 172, 123, 123, 89, 163, 76, 4, 219, 145, 36, 194, 199, 34, 143]

count = 100000
sample_size = 12500
batch_size = 5000
# avg_count = 10

seed = bytes([random.randint(0, 0xff) for i in range(24)])
counter = 0

FILENAME = '/media/nice/HDD/trace/rasp-pi/03_capture_100k_rpi_aes_nicv_test_%s.h5' % (
    time.ctime().replace(' ', '_').replace(':', '_'))

# iv_batch, pt_batch, ct_batch, trace_batch = capture_trace(
#    test_key, count, batch_size, sample_size, FILENAME)
