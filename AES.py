
# Group Member 1: Biniam Girma        ID: 087
# Group Member 2: Samiyas Solomon     ID: 081



import sys
import binascii

# ============================================================
# AES-128 EDUCATIONAL IMPLEMENTATION (VERBOSE)
# ============================================================

# ---------------- AES S-BOX -----------------------
# The Substitution Box (S-Box) replaces each byte with a corresponding byte
# providing non-linearity to the encryption.
S_BOX = [
    [99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118],
    [202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192],
    [183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21],
    [4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117],
    [9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132],
    [83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207],
    [208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168],
    [81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210],
    [205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115],
    [96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219],
    [224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121],
    [231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8],
    [186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138],
    [112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158],
    [225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223],
    [140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22]
]

# Generate Inverse S-Box for Decryption
INV_S_BOX = [[0]*16 for _ in range(16)]
for i in range(16):
    for j in range(16):
        val = S_BOX[i][j]
        INV_S_BOX[val >> 4][val & 0x0F] = i * 16 + j

# Round Constants (RCON) used in Key Expansion
RCON = [
    [1,0,0,0],[2,0,0,0],[4,0,0,0],[8,0,0,0],
    [16,0,0,0],[32,0,0,0],[64,0,0,0],
    [128,0,0,0],[27,0,0,0],[54,0,0,0]
]

# ---------------- HELPER FUNCTIONS ----------------

def print_state(state, title):
    """Prints the 4x4 state matrix in Hexadecimal format."""
    print(f"\n--- {title} ---")
    for row in state:
        # Format each byte as 2-digit Hex
        print(" ".join(f"{b:02X}" for b in row))

def xor_words(a, b):
    """XORs two 4-byte words."""
    return [x ^ y for x, y in zip(a, b)]

def rot_word(word):
    """Rotates a word (array of 4 bytes) to the left by 1 byte."""
    return word[1:] + word[:1]

def sub_word(word):
    """Applies S-Box substitution to a word."""
    return [S_BOX[b >> 4][b & 0x0F] for b in word]

def key_expansion(key):
    """
    Expands the original 16-byte key into 44 words (176 bytes)
    required for the 11 AddRoundKey steps (Initial + 10 Rounds).
    """
    key_bytes = [ord(c) for c in key]
    w = [key_bytes[i:i+4] for i in range(0, 16, 4)]
    
    for i in range(4, 44):
        temp = w[i-1]
        if i % 4 == 0:
            # Complex transformation for every 4th word
            temp = xor_words(sub_word(rot_word(temp)), RCON[i//4 - 1])
        w.append(xor_words(w[i-4], temp))
    return w

def words_to_round_key(words):
    """Converts a list of 4 words into a 4x4 matrix."""
    return [[words[col][row] for col in range(4)] for row in range(4)]

def add_round_key(state, round_key):
    """XORs the current State with the Round Key."""
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[i][j]

def sub_bytes(state):
    """Replaces every byte in the State using the S-Box."""
    for i in range(4):
        for j in range(4):
            b = state[i][j]
            state[i][j] = S_BOX[b >> 4][b & 0x0F]

def inv_sub_bytes(state):
    """Replaces every byte in the State using the Inverse S-Box."""
    for i in range(4):
        for j in range(4):
            b = state[i][j]
            state[i][j] = INV_S_BOX[b >> 4][b & 0x0F]

def shift_rows(state):
    """
    Cyclically shifts rows to the left.
    Row 0: No shift
    Row 1: Shift 1
    Row 2: Shift 2
    Row 3: Shift 3
    """
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

def inv_shift_rows(state):
    """Inverse shift (cyclically shift right)."""
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]

def gmul(a, b):
    """Galois Field Multiplication GF(2^8)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B # Irreducible polynomial 0x11B
        b >>= 1
    return p

def mix_columns(state):
    """Mixes columns to provide diffusion."""
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        state[0][c] = gmul(col[0],2)^gmul(col[1],3)^col[2]^col[3]
        state[1][c] = col[0]^gmul(col[1],2)^gmul(col[2],3)^col[3]
        state[2][c] = col[0]^col[1]^gmul(col[2],2)^gmul(col[3],3)
        state[3][c] = gmul(col[0],3)^col[1]^col[2]^gmul(col[3],2)

def inv_mix_columns(state):
    """Inverse MixColumns using 14, 11, 13, 9."""
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        state[0][c] = gmul(col[0],14)^gmul(col[1],11)^gmul(col[2],13)^gmul(col[3],9)
        state[1][c] = gmul(col[0],9)^gmul(col[1],14)^gmul(col[2],11)^gmul(col[3],13)
        state[2][c] = gmul(col[0],13)^gmul(col[1],9)^gmul(col[2],14)^gmul(col[3],11)
        state[3][c] = gmul(col[0],11)^gmul(col[1],13)^gmul(col[2],9)^gmul(col[3],14)

# ---------------- AES ENCRYPTION ----------------

def aes_encrypt_verbose(plaintext, key):
    # Convert plaintext (string) to State Matrix (4x4 integers)
    # Note: This implementation uses Row-Major filling
    state = [[ord(plaintext[i + 4*j]) for i in range(4)] for j in range(4)]
    
    # Expand the key into 11 Round Keys
    keys = key_expansion(key)

    print_state(state, "INITIAL PLAINTEXT STATE")

    # The Loop covers: 
    # r=0: AddKey(0) -> Start of Round 1 logic
    # r=1..9: Main rounds
    # r=10: Final AddKey
    for r in range(11):
        # Extract the Round Key for this round
        round_key = words_to_round_key(keys[4*r:4*(r+1)])
        print_state(round_key, f"ROUND {r} KEY")

        # AddRoundKey Step
        add_round_key(state, round_key)
        print_state(state, f"State after AddRoundKey (Key {r})")

        # If it's the 11th step (index 10), we stop here (Final Round Logic end)
        if r == 10:
            break

        # --- Standard Round Transformations ---
        sub_bytes(state) # Non-linearity
        shift_rows(state)# Permutation
        
        # MixColumns is applied in Rounds 1-9, but NOT in the final round
        # In this loop structure, r=9 corresponds to the 10th round body processing
        if r != 9:
            mix_columns(state)

    return state

# ---------------- AES DECRYPTION ----------------

def aes_decrypt_verbose(state, key):
    keys = key_expansion(key)

    print_state(state, "INITIAL CIPHERTEXT STATE")

    # Iterate backwards from Round 10 down to 0
    for r in range(10, -1, -1):
        round_key = words_to_round_key(keys[4*r:4*(r+1)])
        print_state(round_key, f"ROUND {r} KEY")

        add_round_key(state, round_key)
        print_state(state, f"State after AddRoundKey (Key {r})")

        if r == 0:
            break

        # --- Inverse Round Transformations ---
        # Inverse MixColumns is NOT applied in the first step of decryption 
        # (which corresponds to the final round of encryption)
        if r != 10:
            inv_mix_columns(state)

        inv_shift_rows(state)
        inv_sub_bytes(state)

    return state

# ---------------- MENU ----------------

def menu():
    print("\n====== AES-128 MENU ======")
    print("1. Encryption")
    print("2. Decryption")

    choice = input("Choose an option (1 or 2): ")

    if choice not in ['1', '2']:
        print("❌ Invalid choice. Select 1 or 2 only.")
        sys.exit()

    text = ""
    # Encryption: User inputs normal text
    if choice == '1':
        # Loop until user provides exactly 16 characters
        while True:
            text = input("Enter Plaintext (EXACTLY 16 characters): ")
            if len(text) == 16:
                break
            print("❌ Error: Input must be exactly 16 characters. Please correct and try again.")
            
    # Decryption: User inputs Hex String (because ciphertext is binary)
    else:
        print("Enter Ciphertext as HEX string (32 hex digits, e.g., '6353e0...').")
        # Loop until valid 32-hex-digit string representing 16 bytes is provided
        while True:
            hex_input = input("Hex Input: ").strip()
            try:
                raw_bytes = binascii.unhexlify(hex_input)
            except (binascii.Error, TypeError):
                print("❌ Error: Invalid Hex string. Please correct and try again.")
                continue
            if len(raw_bytes) != 16:
                print("❌ Error: Hex input must represent exactly 16 bytes. Please correct and try again.")
                continue
            text = raw_bytes.decode('latin-1')
            break

    key = input("Enter Secret Key (EXACTLY 16 characters): ")
    # Loop until key is exactly 16 characters
    while len(key) != 16:
        print("❌ Error: Key must be exactly 16 characters. Please correct and try again.")
        key = input("Enter Secret Key (EXACTLY 16 characters): ")

    return choice, text, key

def main():
    choice, text, key = menu()

    if choice == '1':
        # Encryption path
        encrypted_state = aes_encrypt_verbose(text, key)
        
        # Flatten state to bytes for final display
        flat_bytes = []
        for j in range(4):
            for i in range(4):
                flat_bytes.append(encrypted_state[j][i])
        
        print("\n" + "="*30)
        print(f"ENCRYPTION COMPLETE")
        # Print result as Hex String (easiest to read)
        hex_output = "".join(f"{b:02x}" for b in flat_bytes)
        print(f"Ciphertext (Hex): {hex_output}")
        print("="*30)

    else:
        # Decryption path
        # Convert the latin-1 string back to state matrix
        state = [[ord(text[i + 4*j]) for i in range(4)] for j in range(4)]
        
        decrypted_state = aes_decrypt_verbose(state, key)
        
        # Flatten state to string
        result_chars = []
        for j in range(4):
            for i in range(4):
                result_chars.append(chr(decrypted_state[j][i]))
        
        print("\n" + "="*30)
        print(f"DECRYPTION COMPLETE")
        print(f"Decrypted Text: {''.join(result_chars)}")
        print("="*30)

if __name__ == '__main__':
    main()