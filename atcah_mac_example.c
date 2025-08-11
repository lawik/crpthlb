#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "cryptoauthlib.h"
#include "host/atca_host.h"

// Helper function to print hex data
void print_hex(const char* label, const uint8_t* data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

int main() {
    ATCA_STATUS status;
    atca_temp_key_t temp_key;

    // Example data for MAC calculation
    uint8_t key[32] = {
        0x37, 0x80, 0xe6, 0x3d, 0x49, 0x68, 0xad, 0xe5,
        0xd8, 0x22, 0xc0, 0x13, 0xfc, 0xc3, 0x23, 0x84,
        0x5d, 0x1b, 0x56, 0x9f, 0xe7, 0x05, 0xb6, 0x00,
        0x06, 0xfe, 0xec, 0x14, 0x5a, 0x0e, 0x26, 0x78
    };


    uint8_t challenge[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };

    // Initialize TempKey structure for mode 0x06
    memset(&temp_key, 0, sizeof(temp_key));
    uint8_t temp_key_data[32] = {
        0x37, 0x80, 0xe6, 0x3d, 0x49, 0x68, 0xad, 0xe5,
        0xd8, 0x22, 0xc0, 0x13, 0xfc, 0xc3, 0x23, 0x84,
        0x5d, 0x1b, 0x56, 0x9f, 0xe7, 0x05, 0xb6, 0x00,
        0x06, 0xfe, 0xec, 0x14, 0x5a, 0x0e, 0x26, 0x78
    };
    memcpy(temp_key.value, temp_key_data, sizeof(temp_key_data));
    temp_key.source_flag = 1;  // Started from random nonce
    temp_key.no_mac_flag = 0;  // MAC command allowed
    temp_key.valid = 1;        // TempKey is valid
    temp_key.is_64 = 0;        // TempKey has 32 bytes

    uint8_t response[32];
    uint8_t otp[11] = {0}; // OTP data (usually zeros for basic MAC)
    uint8_t sn[9] = {       // Serial number (example)
        0x1, 0x23, 0x61, 0x7D, 0x25, 0xC1, 0xDF, 0xB8, 0xEE
    };

    // Set up the MAC parameter structure
    struct atca_mac_in_out mac_params;
    memset(&mac_params, 0, sizeof(mac_params));

    mac_params.mode = 0x06;        // Mode (no TempKey)
    mac_params.key_id = 0x01;      // KeyID/SlotID
    mac_params.challenge = challenge;
    mac_params.key = key;
    mac_params.otp = otp;
    mac_params.sn = sn;
    mac_params.response = response;
    mac_params.temp_key = &temp_key;    // Using TempKey

    printf("=== ATCAH_MAC Example ===\n\n");

    // Print input data
    print_hex("Key", key, sizeof(key));
    print_hex("Challenge", challenge, sizeof(challenge));
    print_hex("OTP", otp, sizeof(otp));
    print_hex("Serial Number", sn, sizeof(sn));
    printf("Mode: 0x%02X\n", mac_params.mode);
    printf("Key ID: 0x%04X\n", mac_params.key_id);

    printf("\n--- Calculating MAC ---\n");

    // Call atcah_mac function with the new API
    status = atcah_mac(&mac_params);

    if (status == ATCA_SUCCESS) {
        printf("MAC calculation successful!\n");
        print_hex("MAC Response", response, sizeof(response));
        return 0;
    } else {
        printf("MAC calculation failed with status: 0x%02X\n", status);

        // Print common error meanings
        switch(status) {
            case ATCA_BAD_PARAM:
                printf("Error: Bad parameter\n");
                break;
            case ATCA_INVALID_ID:
                printf("Error: Invalid ID\n");
                break;
            case ATCA_INVALID_SIZE:
                printf("Error: Invalid size\n");
                break;
            default:
                printf("Error: Unknown error code\n");
                break;
        }
        return 1;
    }

    printf("\n=== Verification Example ===\n");

    // Example of verifying the MAC by recalculating
    uint8_t verify_response[32];
    struct atca_mac_in_out verify_params;
    memset(&verify_params, 0, sizeof(verify_params));

    // Copy parameters for verification
    verify_params.mode = mac_params.mode;
    verify_params.key_id = mac_params.key_id;
    verify_params.challenge = challenge;
    verify_params.key = key;
    verify_params.otp = otp;
    verify_params.sn = sn;
    verify_params.response = verify_response;
    verify_params.temp_key = NULL;

    status = atcah_mac(&verify_params);

    if (status == ATCA_SUCCESS) {
        if (memcmp(response, verify_response, sizeof(response)) == 0) {
            printf("MAC verification: PASSED\n");
            printf("The MAC calculation is deterministic and correct.\n");
        } else {
            printf("MAC verification: FAILED\n");
            print_hex("Original MAC", response, sizeof(response));
            print_hex("Verify MAC", verify_response, sizeof(verify_response));
        }
    } else {
        printf("MAC verification calculation failed: 0x%02X\n", status);
    }

    printf("\n=== Different Challenge Example ===\n");

    // Try with a different challenge to show MAC changes
    uint8_t challenge2[32] = {
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f
    };

    uint8_t response2[32];
    struct atca_mac_in_out mac_params2;
    memset(&mac_params2, 0, sizeof(mac_params2));

    mac_params2.mode = 0x00;
    mac_params2.key_id = 0x00;
    mac_params2.challenge = challenge2;
    mac_params2.key = key;
    mac_params2.otp = otp;
    mac_params2.sn = sn;
    mac_params2.response = response2;
    mac_params2.temp_key = NULL;

    status = atcah_mac(&mac_params2);

    if (status == ATCA_SUCCESS) {
        printf("MAC with different challenge:\n");
        print_hex("Challenge 2", challenge2, sizeof(challenge2));
        print_hex("MAC Response 2", response2, sizeof(response2));

        if (memcmp(response, response2, sizeof(response)) != 0) {
            printf("✓ Different challenges produce different MACs (as expected)\n");
        } else {
            printf("⚠ Warning: Same MAC for different challenges (unexpected)\n");
        }
    } else {
        printf("Second MAC calculation failed: 0x%02X\n", status);
    }

    printf("\n=== Different Key Example ===\n");

    // Try with a different key to show MAC changes
    uint8_t key2[32] = {
        0xa5, 0x5a, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
        0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66
    };

    uint8_t response3[32];
    struct atca_mac_in_out mac_params3;
    memset(&mac_params3, 0, sizeof(mac_params3));

    mac_params3.mode = 0x00;
    mac_params3.key_id = 0x00;
    mac_params3.challenge = challenge; // Same challenge as first example
    mac_params3.key = key2;            // Different key
    mac_params3.otp = otp;
    mac_params3.sn = sn;
    mac_params3.response = response3;
    mac_params3.temp_key = NULL;

    status = atcah_mac(&mac_params3);

    if (status == ATCA_SUCCESS) {
        printf("MAC with different key:\n");
        print_hex("Key 2", key2, sizeof(key2));
        print_hex("MAC Response 3", response3, sizeof(response3));

        if (memcmp(response, response3, sizeof(response)) != 0) {
            printf("✓ Different keys produce different MACs (as expected)\n");
        } else {
            printf("⚠ Warning: Same MAC for different keys (unexpected)\n");
        }
    } else {
        printf("Third MAC calculation failed: 0x%02X\n", status);
    }

    return 0;
}
