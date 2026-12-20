/**
 * @file      storage.c
 * @brief     Mender storage interface for Zephyr platform
 *
 * Copyright joelguittet and mender-mcu-client contributors
 * Copyright Northern.tech AS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <errno.h>
#include <zephyr/drivers/flash.h>
/* Zephyr 4.4 moved NVS to the KVSS subsystem: zephyr/fs/nvs.h -> zephyr/kvss/nvs.h. */
#if defined(__has_include) && __has_include(<zephyr/kvss/nvs.h>)
#include <zephyr/kvss/nvs.h>
#else
#include <zephyr/fs/nvs.h>
#endif
#include <zephyr/storage/flash_map.h>
#include "log.h"
#include "storage.h"

/* Zephyr 4.4 renamed FIXED_PARTITION_* to PARTITION_*. */
#ifndef PARTITION_DEVICE
#define PARTITION_DEVICE(label) FIXED_PARTITION_DEVICE(label)
#endif
#ifndef PARTITION_ID
#define PARTITION_ID(label) FIXED_PARTITION_ID(label)
#endif

#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
#include <zephyr/sys/crc.h>
#endif /* CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC */

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
#include <zephyr/fs/fcb.h>
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

/**
 * @brief Non-volatile storage
 *
 * Either the storage_partition or mender_partition can be easily selected. A
 * custom partition can be used by providing a non-weak implementation of the
 * function below, specifying the storage parameters.
 *
 * In case of the two easy-to-select partitions, a sector offset can be
 * specified to leave room for application code in front of the Mender data.
 */
#ifdef CONFIG_MENDER_STORAGE_PARTITION_STORAGE_PARTITION
#define MENDER_STORAGE_LABEL storage_partition
#endif /* CONFIG_MENDER_STORAGE_PARTITION_STORAGE_PARTITION */
#ifdef CONFIG_MENDER_STORAGE_PARTITION_MENDER_PARTITION
#define MENDER_STORAGE_LABEL mender_partition
#endif /* CONFIG_MENDER_STORAGE_PARTITION_MENDER_PARTITION */

#ifndef CONFIG_MENDER_STORAGE_SECTOR_OFFSET
#define CONFIG_MENDER_STORAGE_SECTOR_OFFSET 0
#endif /* CONFIG_MENDER_STORAGE_SECTOR_OFFSET */

/**
 * @brief A weak implementation of the mender_get_storage_spec() function
 * @note Implementations using a custom partition have to provide a non-weak implementation of this
 *       function providing the respective data.
 */
MENDER_FUNC_WEAK mender_err_t
mender_get_storage_spec(const struct device **dev, int *part_id, uint16_t *sector_offset) {
#ifndef MENDER_STORAGE_LABEL
    /* If the above macros don't define MENDER_STORAGE_LABEL, it means that a
       custom label is being used and this weak function should be hidden by
       another implementation and thus never called. */
    return MENDER_NOT_IMPLEMENTED;
#else
    /* Otherwise we set the parameters based on the values defined above. */
    *dev     = PARTITION_DEVICE(MENDER_STORAGE_LABEL);
    *part_id = PARTITION_ID(MENDER_STORAGE_LABEL);

    *sector_offset = CONFIG_MENDER_STORAGE_SECTOR_OFFSET;

    return MENDER_OK;
#endif /* MENDER_STORAGE_LABEL */
}

/**
 * @brief Flash sectors used by Mender
 */
#ifdef CONFIG_MENDER_STORAGE_PARTITION_CUSTOM

/* We need to allocate this dynamically based on the storage spec in case of
   custom partitioning. Not as nice as a static array, but it's a penalty for
   not using mender_partition (or storage_partition). */
static struct flash_sector *flash_sectors = NULL;

#else /* CONFIG_MENDER_STORAGE_PARTITION_CUSTOM */

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
static struct flash_sector
    flash_sectors[CONFIG_MENDER_STORAGE_SECTOR_OFFSET + CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT + CONFIG_MENDER_STORAGE_DEPLOYMENT_LOGS_SECTORS];
#else  /* CONFIG_MENDER_DEPLOYMENT_LOGS */
static struct flash_sector flash_sectors[CONFIG_MENDER_STORAGE_SECTOR_OFFSET + CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT];
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

#endif /* CONFIG_MENDER_STORAGE_PARTITION_CUSTOM */

/**
 * @brief NVS keys
 */
#define MENDER_STORAGE_NVS_INIT_MARKER     0
#define MENDER_STORAGE_NVS_PRIVATE_KEY     1
#define MENDER_STORAGE_NVS_PUBLIC_KEY      2
#define MENDER_STORAGE_NVS_DEPLOYMENT_DATA 3
#define MENDER_STORAGE_NVS_PROVIDES        4
#define MENDER_STORAGE_NVS_ARTICACT_NAME   5

/**
 * @brief NVS init marker
 * @note Written once the NVS area is known to contain Mender data (or has been
 *       erased), so that an area that was never erased or belongs to something
 *       else can be detected on the next mount.
 */
#define MENDER_STORAGE_NVS_MARKER_MAGIC   0x4d454e444552ULL /* "MENDER" */
#define MENDER_STORAGE_NVS_MARKER_VERSION 1

struct __packed mender_storage_nvs_marker {
    uint64_t magic;
    uint32_t offset; /* absolute offset of the NVS area on the flash device */
    uint16_t sector_size;
    uint8_t  version;
    uint8_t  reserved; /* always 0 */
};
BUILD_ASSERT(16 == sizeof(struct mender_storage_nvs_marker), "NVS marker layout must not contain padding");

typedef enum {
    MENDER_MARKER_MATCH,       /* marker present and matches the expected one */
    MENDER_MARKER_MISMATCH,    /* something is stored under the marker ID, but it is not our marker */
    MENDER_MARKER_UNAVAILABLE, /* marker is not present or could not be read */
} mender_storage_nvs_marker_state_t;

typedef enum {
    MENDER_ENTRY_ABSENT,     /* nothing stored under the ID */
    MENDER_ENTRY_VALID,      /* stored data looks like Mender data */
    MENDER_ENTRY_INVALID,    /* stored data is not valid Mender data */
    MENDER_ENTRY_READ_ERROR, /* reading the entry failed */
} mender_storage_nvs_entry_state_t;

/**
 * @brief Cached Artifact name
 */
static char *cached_artifact_name = NULL;

/**
 * @brief NVS storage handle
 */
static struct nvs_fs mender_storage_nvs_handle;

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
/* just some fixed magic value the FCB implementation uses to mark
   in-use/erased/... sectors */
#define DEPLOYMENT_LOGS_MAGIC_VALUE 0x2AABEE35

/**
 * @brief A Flash Circular Buffer for storing deployment logs
 */
static struct fcb depl_logs_buffer;

#define DEPL_LOGS_MAX_MSG_LEN 255
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

static mender_err_t
nvs_read_alloc(struct nvs_fs *nvs, uint16_t id, void **data, size_t *length) {
    ssize_t ret;

    /* Peek read to retrieve length of the data */
    uint8_t byte;
    ret = nvs_read(nvs, id, &byte, 0);
    if (ret <= 0) {
        return (0 == ret || -ENOENT == ret) ? MENDER_NOT_FOUND : MENDER_FAIL;
    }
    *length = (size_t)ret;

    /* Allocate memory */
    *data = mender_malloc(*length);
    if (NULL == *data) {
        mender_log_error("Unable to allocate memory for: %d", id);
        return MENDER_FAIL;
    }

    /* Read data */
    ret = nvs_read(nvs, id, *data, *length);
    if (ret < 0) {
        FREE_AND_NULL(*data);
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

static mender_storage_nvs_entry_state_t
entry_check(struct nvs_fs *fs, uint16_t id, bool (*validate)(const uint8_t *data, size_t length)) {
    void  *data;
    size_t length;

    mender_err_t ret = nvs_read_alloc(fs, id, &data, &length);
    if (MENDER_NOT_FOUND == ret) {
        return MENDER_ENTRY_ABSENT;
    }
    if (MENDER_OK != ret) {
        return MENDER_ENTRY_READ_ERROR;
    }

    bool valid = validate(data, length);
    mender_free(data);

    return valid ? MENDER_ENTRY_VALID : MENDER_ENTRY_INVALID;
}

static inline bool
checked_nvs_write(struct nvs_fs *fs, uint16_t id, const void *data, size_t len) {
    ssize_t ret = nvs_write(fs, id, data, len);
    /* nvs_write() docs say:
     *    When a rewrite of the same data already stored is attempted, nothing is written to flash, thus 0 is returned.
     */
    return (len == ret) || (0 == ret);
}

static void
marker_build_expected(const struct nvs_fs *fs, struct mender_storage_nvs_marker *marker) {

    assert(NULL != fs);
    assert(NULL != marker);

    /* Zero everything first so that the reserved byte is defined for the
       memcmp() in marker_read_state() */
    memset(marker, 0, sizeof(*marker));
    marker->magic       = MENDER_STORAGE_NVS_MARKER_MAGIC;
    marker->offset      = (uint32_t)fs->offset;
    marker->sector_size = fs->sector_size;
    marker->version     = MENDER_STORAGE_NVS_MARKER_VERSION;
}

static mender_storage_nvs_marker_state_t
marker_read_state(struct nvs_fs *fs) {

    assert(NULL != fs);

    struct mender_storage_nvs_marker expected;
    struct mender_storage_nvs_marker stored;

    marker_build_expected(fs, &expected);

    /* nvs_read() returns the length of the stored item, which may be larger
       than the buffer we provide (only sizeof(stored) bytes are copied then) */
    ssize_t ret = nvs_read(fs, MENDER_STORAGE_NVS_INIT_MARKER, &stored, sizeof(stored));
    if ((-ENOENT == ret) || (0 == ret)) {
        return MENDER_MARKER_UNAVAILABLE;
    }
    if (ret < 0) {
        mender_log_error("Unable to read NVS init marker [%d]", (int)-ret);
        return MENDER_MARKER_UNAVAILABLE;
    }
    if (sizeof(stored) != (size_t)ret) {
        mender_log_debug("NVS init marker has unexpected size %d", (int)ret);
        return MENDER_MARKER_MISMATCH;
    }
    if (0 != memcmp(&expected, &stored, sizeof(stored))) {
        mender_log_debug("NVS init marker mismatch (magic: 0x%" PRIx64 ", version: %u, offset: 0x%" PRIx32 ", sector size: %u)",
                         stored.magic,
                         stored.version,
                         stored.offset,
                         stored.sector_size);
        return MENDER_MARKER_MISMATCH;
    }

    return MENDER_MARKER_MATCH;
}

/**
 * @brief Erase the sectors used by Mender NVS (and nothing else) and mount NVS again
 * @note Does not use nvs_clear() because that requires a mounted NVS, which is
 *       exactly what is not available when mounting fails.
 */
static mender_err_t
nvs_area_wipe_and_mount(struct nvs_fs *fs, int part_id, const char *reason) {
    const struct flash_area *fap;
    int                      result;

    mender_log_warning("Mender NVS area not usable (%s), erasing", reason);
    /* Open NVS storage area */
    if (0 != (result = flash_area_open(part_id, &fap))) {
        mender_log_error("Unable to open the Mender storage flash area");
        return MENDER_FAIL;
    }

    /* Erase */
    result = flash_area_flatten(fap, fs->offset - fap->fa_off, (size_t)fs->sector_size * fs->sector_count);
    flash_area_close(fap);
    if (0 != result) {
        mender_log_error("Unable to erase the Mender NVS area [%d]", -result);
        return MENDER_FAIL;
    }

    /* Remount NVS storage */
    if (0 != (result = nvs_mount(fs))) {
        mender_log_error("Unable to mount NVS storage after erasing, result = %d", result);
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
/**
 * @brief Create a copy of data with its CRC32 appended
 * @param data Data to compute the CRC of
 * @param data_len Length of data
 * @param out_len Length of the returned buffer (data_len + CRC size)
 * @return Newly allocated buffer owned by the caller, NULL on allocation failure
 */
static uint8_t *
crc_add(const uint8_t *data, size_t data_len, size_t *out_len) {

    assert(NULL != data);
    assert(NULL != out_len);

    uint32_t crc = crc32_ieee(data, data_len);
    uint8_t *buf = mender_malloc(data_len + sizeof(crc));
    if (NULL == buf) {
        return NULL;
    }
    memcpy(buf, data, data_len);
    memcpy(buf + data_len, &crc, sizeof(crc));
    *out_len = data_len + sizeof(crc);

    return buf;
}

static mender_err_t
crc_check(const unsigned char *data, const size_t data_len) {

    assert(NULL != data);

    if (data_len > sizeof(uint32_t)) {

        /* Extract the CRC  */
        uint32_t crc = *(uint32_t *)(data + data_len - sizeof(crc));

        /* Compute CRC of the loaded data */
        uint32_t computed_crc = crc32_ieee(data, data_len - sizeof(crc));

        if (computed_crc != crc) {
            mender_log_error("CRC mismatch in deployment data");
            return MENDER_FAIL;
        }
    } else {
        mender_log_error("Invalid deployment data size (too small for CRC)");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}
#endif /* CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC */

static bool
deployment_data_valid(const uint8_t *data, size_t length) {
#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
    return MENDER_OK == crc_check(data, length);
#else
    return mender_utils_cstring_valid(data, length);
#endif
}

/**
 * @brief Check whether the NVS (without an init marker) contains data written by an
 *        older Mender client which must be preserved
 * @param fs NVS file system
 * @param valid set to true if at least one Mender entry is present and all present
 *        entries are valid, false otherwise (nothing to preserve or garbage found)
 * @return MENDER_OK if the check was done, MENDER_FAIL if an entry could not be read
 */
static mender_err_t
legacy_data_looks_valid(struct nvs_fs *fs, bool *valid) {
    static const struct {
        uint16_t    id;
        const char *name;
        bool (*validate)(const uint8_t *data, size_t length);
    } entries[] = {
        { MENDER_STORAGE_NVS_PRIVATE_KEY, "private key", mender_utils_der_sequence_valid },
        { MENDER_STORAGE_NVS_PUBLIC_KEY, "public key", mender_utils_der_sequence_valid },
        { MENDER_STORAGE_NVS_DEPLOYMENT_DATA, "deployment data", deployment_data_valid },
        { MENDER_STORAGE_NVS_PROVIDES, "provides", mender_utils_cstring_valid },
        { MENDER_STORAGE_NVS_ARTICACT_NAME, "artifact name", mender_utils_cstring_valid },
    };

    size_t n_valid = 0;
    for (size_t i = 0; i < ARRAY_SIZE(entries); i++) {
        switch (entry_check(fs, entries[i].id, entries[i].validate)) {
            case MENDER_ENTRY_VALID:
                n_valid++;
                break;
            case MENDER_ENTRY_INVALID:
                mender_log_debug("Invalid %s found in NVS without init marker", entries[i].name);
                *valid = false;
                return MENDER_OK;
            case MENDER_ENTRY_READ_ERROR:
                /* the entry may be valid, do not risk wiping it */
                mender_log_error("Unable to read %s from NVS without init marker", entries[i].name);
                return MENDER_FAIL;
            case MENDER_ENTRY_ABSENT:
                break;
        }
    }

    *valid = (n_valid > 0);
    return MENDER_OK;
}

mender_err_t
mender_storage_init(void) {
    int                      result;
    int                      part_id;
    uint16_t                 sector_offset;
    uint32_t                 n_sectors;
    const struct flash_area *fap;
    off_t                    part_offset;
    mender_err_t             ret;

    ret = mender_get_storage_spec(&(mender_storage_nvs_handle.flash_device), &part_id, &sector_offset);

#ifndef CONFIG_MENDER_STORAGE_PARTITION_CUSTOM
    if (MENDER_OK != ret) {
        /* This should never happen with a non-custom partition spec and
           tests/debug builds should fail hard. */
        assert(false);

        mender_log_error("Failed to get storage spec");
        return MENDER_FAIL;
    }
    /* With non-custom storage, we already know the number of sectors we need to
       work with. */
    n_sectors = sizeof(flash_sectors) / sizeof(flash_sectors[0]);
#else
    if (MENDER_OK != ret) {
        mender_log_error("Failed to get custom storage spec");
        return MENDER_FAIL;
    }
    /* With custom storage, we need to use the sector offset from
       mender_get_storage_spec() to find out how many offsets we need to work
       with. */
    n_sectors = sector_offset + CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT + CONFIG_MENDER_STORAGE_DEPLOYMENT_LOGS_SECTORS;
    if (NULL == (flash_sectors = mender_calloc(sizeof(struct flash_sector), n_sectors))) {
        mender_log_error("Cannot allocate memory");
        return MENDER_FAIL;
    }
#endif /* CONFIG_MENDER_STORAGE_PARTITION_CUSTOM */

    /* Get flash info */
    /** First check if the device is ready. */
    if (!device_is_ready(mender_storage_nvs_handle.flash_device)) {
        mender_log_error("Flash device not ready");
        return MENDER_FAIL;
    }

    /** Then get the information about the partition offset on the device
        (flash_sectors[0].fs_off below is an offset relative to the partition
        start). */
    if (0 != (result = flash_area_open(part_id, &fap))) {
        mender_log_error("Unable to open the Mender storage flash area");
        return MENDER_FAIL;
    }
    part_offset = fap->fa_off;
    flash_area_close(fap);

    /** Then get information about the individual sectors. */
    const uint32_t n_sectors_required = n_sectors; /* optimized out for sure */
    result                            = flash_area_get_sectors(part_id, &n_sectors, flash_sectors);
    if ((0 != result) && (-ENOMEM != result)) {
        /* -ENOMEM means there were more sectors than the supplied size of the
            sector array (flash_sectors), but we don't worry about that, we just
            need the info about the first N sectors we want to use. */
        mender_log_error("Failed to get info about flash sectors in the Mender flash area [%d]", -result);
        return MENDER_FAIL;
    }
    if (n_sectors != n_sectors_required) {
        mender_log_error("Not enough sectors on the flash for Mender (required: %" PRIu32 ", available: %" PRIu32 ")", n_sectors_required, n_sectors);
        return MENDER_FAIL;
    }

    /** Take sector size from the first sector. */
    mender_storage_nvs_handle.offset       = part_offset + flash_sectors[sector_offset].fs_off;
    mender_storage_nvs_handle.sector_size  = (uint16_t)flash_sectors[sector_offset].fs_size;
    mender_storage_nvs_handle.sector_count = CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT;

    /* Mount NVS */
    bool wiped = false;
    if (0 != (result = nvs_mount(&mender_storage_nvs_handle))) {
        mender_log_warning("Unable to mount NVS storage, result = %d", result);
        if (MENDER_OK != nvs_area_wipe_and_mount(&mender_storage_nvs_handle, part_id, "mount failed")) {
            return MENDER_FAIL;
        }
        wiped = true;
    }

    if (!wiped) {
        const char *wipe_reason = NULL;

        switch (marker_read_state(&mender_storage_nvs_handle)) {
            case MENDER_MARKER_MATCH:
                break;
            case MENDER_MARKER_MISMATCH:
                wipe_reason = "init marker mismatch";
                break;
            case MENDER_MARKER_UNAVAILABLE: {
                bool legacy_valid;
                if (MENDER_OK != legacy_data_looks_valid(&mender_storage_nvs_handle, &legacy_valid)) {
                    return MENDER_FAIL;
                }
                if (legacy_valid) {
                    mender_log_info("Existing Mender data found in NVS, adding init marker");
                } else {
                    wipe_reason = "no init marker and no valid Mender data";
                }
                break;
            }
        }

        if (NULL != wipe_reason) {
            if (MENDER_OK != nvs_area_wipe_and_mount(&mender_storage_nvs_handle, part_id, wipe_reason)) {
                return MENDER_FAIL;
            }
        }
    }

    /* marker written last such that reset during wipe results in new wipe next boot */
    struct mender_storage_nvs_marker marker;
    marker_build_expected(&mender_storage_nvs_handle, &marker);
    if (!checked_nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_INIT_MARKER, &marker, sizeof(marker))) {
        mender_log_error("Unable to write NVS init marker");
        return MENDER_FAIL;
    }
    mender_log_debug("Initialized Mender NVS at 0x%jx with %u sectors (%zu bytes available)",
                     (uintmax_t)mender_storage_nvs_handle.offset,
                     mender_storage_nvs_handle.sector_count,
                     (size_t)(mender_storage_nvs_handle.sector_count - 1) * mender_storage_nvs_handle.sector_size);

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
    /* Initialize the Flash Circular Buffer (FCB) for deployment logs. */

    depl_logs_buffer.f_magic       = DEPLOYMENT_LOGS_MAGIC_VALUE;
    depl_logs_buffer.f_version     = 0; /* we don't version the data so 0 always */
    depl_logs_buffer.f_sector_cnt  = CONFIG_MENDER_STORAGE_DEPLOYMENT_LOGS_SECTORS;
    depl_logs_buffer.f_scratch_cnt = 0; /* no scratch sector, we don't use it */
    depl_logs_buffer.f_sectors     = flash_sectors + sector_offset + CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT;

    if (0 != (result = fcb_init(part_id, &depl_logs_buffer))) {
        mender_log_debug("Failed to initialize deployment logs FCB, erasing the particular flash area");

        if (0 != (result = flash_area_open(part_id, &fap))) {
            mender_log_error("Unable to open the Mender storage flash area");
            return MENDER_FAIL;
        }

        /* flatten means: Erase flash area or fill with erase-value. */
        result = flash_area_flatten(
            fap, depl_logs_buffer.f_sectors[0].fs_off, depl_logs_buffer.f_sectors[0].fs_size * CONFIG_MENDER_STORAGE_DEPLOYMENT_LOGS_SECTORS);
        flash_area_close(fap);
        if (0 != result) {
            mender_log_error("Failed to erase the flash area for deployment logs");
        }
        /* Now, try again. */
        if (0 != (result = fcb_init(part_id, &depl_logs_buffer))) {
            mender_log_error("Unable to initialize the Flash Circular Buffer for deployment logs [%d]", -result);
            return MENDER_FAIL;
        }
    }
    mender_log_debug("Initialized deployment logs FCB at 0x%jx with %u sectors (%zu bytes available)",
                     (uintmax_t)part_offset + flash_sectors[sector_offset + CONFIG_MENDER_STORAGE_NVS_SECTOR_COUNT].fs_off,
                     depl_logs_buffer.f_sector_cnt,
                     depl_logs_buffer.f_sector_cnt * mender_storage_nvs_handle.sector_size);
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

    return MENDER_OK;
}

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
static mender_err_t
get_next_fcb_entry(const struct flash_area *fap, struct fcb_entry *entry, size_t msg_size) {
    int result = fcb_append(&depl_logs_buffer, msg_size, entry);
    if (-ENOSPC == result) {
        /* If no space, rotate the FCB (drop/erase one sector of data and start
           writing to it from the start) */
        if (0 != (result = fcb_rotate(&depl_logs_buffer))) {
            mender_log_error("Failed to rotate the deployment logs FCB");
            return MENDER_FAIL;
        }
        const char rotation_msg[] = "<wrn> ------- DEPLOYMENT LOGS ROTATED -------";
        result                    = fcb_append(&depl_logs_buffer, sizeof(rotation_msg), entry);
        if (0 != (result = flash_area_write(fap, entry->fe_sector->fs_off + entry->fe_data_off, rotation_msg, sizeof(rotation_msg)))) {
            mender_log_error("Failed to write message to the FCB entry [%d]", -result);
            return MENDER_FAIL;
        }
        result = fcb_append_finish(&depl_logs_buffer, entry);
        if (0 != result) {
            mender_log_error("Failed to finish append of a rotation entry to the deployment logs FCB");
            return MENDER_FAIL;
        }

        result = fcb_append(&depl_logs_buffer, msg_size, entry);
    }
    return (0 == result) ? MENDER_OK : MENDER_FAIL;
}

mender_err_t
mender_storage_deployment_log_append(const char *msg, size_t msg_size) {
    int          result;
    mender_err_t ret = MENDER_OK;

    msg_size = MIN(DEPL_LOGS_MAX_MSG_LEN + 1, msg_size);

    const struct flash_area *fap;
    if (0 != (result = flash_area_open(PARTITION_ID(MENDER_STORAGE_LABEL), &fap))) {
        mender_log_error("Unable to open the Mender storage flash area [%d]", -result);
        return MENDER_FAIL;
    }

    struct fcb_entry entry = { 0 };
    if (MENDER_OK != get_next_fcb_entry(fap, &entry, msg_size)) {
        mender_log_error("Failed to append a new entry to the deployment logs FCB");
        ret = MENDER_FAIL;
        goto END;
    }
    /* else success, proceed */
    if (0 != (result = flash_area_write(fap, entry.fe_sector->fs_off + entry.fe_data_off, msg, msg_size))) {
        mender_log_error("Failed to write message to the FCB entry [%d]", -result);
        ret = MENDER_FAIL;
        goto END;
    }
    result = fcb_append_finish(&depl_logs_buffer, &entry);
    if (0 != result) {
        mender_log_error("Failed to finish append of a new entry to the deployment logs FCB");
        ret = MENDER_FAIL;
        goto END;
    }

END:
    flash_area_close(fap);

    return ret;
}

mender_err_t
mender_storage_deployment_log_walk(MenderDeploymentLogVisitor visitor_fn, void *ctx) {
    mender_err_t ret = MENDER_OK;
    int          result;
    char         msg[DEPL_LOGS_MAX_MSG_LEN + 1];

    const struct flash_area *fap;
    if (0 != (result = flash_area_open(PARTITION_ID(MENDER_STORAGE_LABEL), &fap))) {
        mender_log_error("Unable to open the Mender storage flash area");
        return MENDER_FAIL;
    }

    struct fcb_entry entry = { 0 };
    result                 = fcb_getnext(&depl_logs_buffer, &entry);
    while (0 == result) {
        if (0 != (result = flash_area_read(fap, entry.fe_sector->fs_off + entry.fe_data_off, (void *)msg, MIN(DEPL_LOGS_MAX_MSG_LEN, entry.fe_data_len)))) {
            mender_log_error("Failed to read FCB entry from flash [%d]", -result);
            ret = MENDER_FAIL;
            goto END;
        }
        msg[MIN(DEPL_LOGS_MAX_MSG_LEN, entry.fe_data_len)] = '\0';
        visitor_fn(msg, ctx);
        result = fcb_getnext(&depl_logs_buffer, &entry);
    }
    if (-ENOTSUP != result) {
        /* -ENOTSUP seems to be the error returned when there's no more data in
            an FCB (see zephyr/subsys/fs/fcb/fcb_getnext.c) */
        mender_log_error("Failed to iterate over saved deployment logs [%d]", -result);
        ret = MENDER_FAIL;
        goto END;
    }

END:
    flash_area_close(fap);

    return ret;
}

mender_err_t
mender_storage_deployment_log_clear(void) {
    int result = fcb_clear(&depl_logs_buffer);
    return (0 == result) ? MENDER_OK : MENDER_FAIL;
}
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

mender_err_t
mender_storage_set_authentication_keys(unsigned char *private_key, size_t private_key_length, unsigned char *public_key, size_t public_key_length) {

    assert(NULL != private_key);
    assert(NULL != public_key);

    /* Write keys */
    if ((nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PRIVATE_KEY, private_key, private_key_length) < 0)
        || (nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PUBLIC_KEY, public_key, public_key_length) < 0)) {
        mender_log_error("Unable to write authentication keys");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

mender_err_t
mender_storage_get_authentication_keys(unsigned char **private_key, size_t *private_key_length, unsigned char **public_key, size_t *public_key_length) {

    assert(NULL != private_key);
    assert(NULL != private_key_length);
    assert(NULL != public_key);
    assert(NULL != public_key_length);

    /* Read private key */
    mender_err_t ret = nvs_read_alloc(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PRIVATE_KEY, (void **)private_key, private_key_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {
            mender_log_debug("Private key not available");
        } else {
            mender_log_error("Unable to read private key");
        }
        return ret;
    }

    /* Read public key */
    ret = nvs_read_alloc(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PUBLIC_KEY, (void **)public_key, public_key_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {
            mender_log_debug("Public key not available");
        } else {
            mender_log_error("Unable to read public key");
        }
        FREE_AND_NULL(*private_key);
        return ret;
    }

    return MENDER_OK;
}

mender_err_t
mender_storage_delete_authentication_keys(void) {

    /* Erase keys */
    if ((0 != nvs_delete(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PRIVATE_KEY))
        || (0 != nvs_delete(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PUBLIC_KEY))) {
        mender_log_error("Unable to erase authentication keys");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

mender_err_t
mender_storage_set_deployment_data(const char *deployment_data) {

    assert(NULL != deployment_data);

    size_t      data_len = strlen(deployment_data) + 1;
    const void *to_write = deployment_data;

#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
    uint8_t *buf = crc_add((const uint8_t *)deployment_data, data_len, &data_len);
    if (NULL == buf) {
        mender_log_error("Unable to allocate memory for deployment data");
        return MENDER_FAIL;
    }
    to_write = buf;
#endif /* CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC */

    /* Write deployment data  */
    mender_err_t ret = MENDER_OK;
    if (nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_DEPLOYMENT_DATA, to_write, data_len) < 0) {
        mender_log_error("Unable to write deployment data");
        ret = MENDER_FAIL;
    }

#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
    mender_free(buf);
#endif /* CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC */

    return ret;
}

mender_err_t
mender_storage_get_deployment_data(char **deployment_data) {

    assert(NULL != deployment_data);
    size_t deployment_data_length = 0;

    /* Read deployment data */
    mender_err_t ret = nvs_read_alloc(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_DEPLOYMENT_DATA, (void **)deployment_data, &deployment_data_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {
            mender_log_debug("Deployment data not available");
        } else {
            mender_log_error("Unable to read deployment data");
        }
        return ret;
    }

#ifdef CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC
    if (MENDER_OK != crc_check(*deployment_data, deployment_data_length)) {
        return MENDER_FAIL;
    }
#endif /* CONFIG_MENDER_STORAGE_DEPLOYMENT_DATA_CRC */

    return MENDER_OK;
}

mender_err_t
mender_storage_delete_deployment_data(void) {

    /* Delete deployment data */
    if (0 != nvs_delete(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_DEPLOYMENT_DATA)) {
        mender_log_error("Unable to delete deployment data");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

#ifdef CONFIG_MENDER_FULL_PARSE_ARTIFACT
#ifdef CONFIG_MENDER_PROVIDES_DEPENDS
mender_err_t
mender_storage_set_provides(mender_key_value_list_t *provides) {

    assert(NULL != provides);

    char *provides_str = NULL;
    if (MENDER_OK != mender_utils_key_value_list_to_string(provides, &provides_str)) {
        return MENDER_FAIL;
    }

    /* Write provides */
    if (nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PROVIDES, provides_str, strlen(provides_str) + 1) < 0) {
        mender_log_error("Unable to write provides");
        mender_free(provides_str);
        return MENDER_FAIL;
    }

    mender_free(provides_str);
    return MENDER_OK;
}

mender_err_t
mender_storage_get_provides(mender_key_value_list_t **provides) {
    assert(NULL != provides);
    assert(NULL == *provides); /* otherwise we prepend to a bad list going nowhere */

    size_t provides_length = 0;

    char *provides_str = NULL;
    /* Read provides */
    mender_err_t ret = nvs_read_alloc(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PROVIDES, (void **)&provides_str, &provides_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {
            mender_log_debug("Provides not available");
        } else {
            mender_log_error("Unable to read provides");
        }
        return ret;
    }

    /* Convert str to key-value list */
    if (MENDER_OK != mender_utils_string_to_key_value_list(provides_str, provides)) {
        mender_free(provides_str);
        return MENDER_FAIL;
    }
    mender_free(provides_str);
    return MENDER_OK;
}

mender_err_t
mender_storage_delete_provides(void) {

    /* Delete provides */
    if (0 != nvs_delete(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_PROVIDES)) {
        mender_log_error("Unable to delete provides");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}
#endif /* CONFIG_MENDER_PROVIDES_DEPENDS */
#endif /* CONFIG_MENDER_FULL_PARSE_ARTIFACT */

mender_err_t
mender_storage_set_artifact_name(const char *artifact_name) {

    assert(NULL != artifact_name);

    /* Write artifact_name */
    if (!checked_nvs_write(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_ARTICACT_NAME, artifact_name, strlen(artifact_name) + 1)) {
        mender_log_error("Unable to write artifact_name");
        return MENDER_FAIL;
    }

    mender_free(cached_artifact_name);
    cached_artifact_name = NULL;

    return MENDER_OK;
}

mender_err_t
mender_storage_get_artifact_name(const char **artifact_name) {

    assert(NULL != artifact_name);

    if (NULL != cached_artifact_name) {
        *artifact_name = cached_artifact_name;
        return MENDER_OK;
    }

    size_t artifact_name_length;

    /* Read artifact_name */
    mender_err_t ret = nvs_read_alloc(&mender_storage_nvs_handle, MENDER_STORAGE_NVS_ARTICACT_NAME, (void **)artifact_name, &artifact_name_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {
            const char *artifact_name_literal;

            /* Get the Artifact Name from the build, if set */
#ifdef CONFIG_MENDER_ARTIFACT_NAME
            if (strlen(CONFIG_MENDER_ARTIFACT_NAME) > 0) {
                artifact_name_literal = CONFIG_MENDER_ARTIFACT_NAME;
            } else {
                artifact_name_literal = "unknown";
            }
#else
            artifact_name_literal = "unknown";
#endif
            if (NULL == (*artifact_name = mender_utils_strdup(artifact_name_literal))) {
                mender_log_error("Unable to allocate memory");
                return MENDER_FAIL;
            }

            cached_artifact_name = (char *)*artifact_name;
            return MENDER_OK;

        } else {
            mender_log_error("Unable to read artifact_name");
        }
    } else {
        cached_artifact_name = (char *)*artifact_name;
    }

    return ret;
}

mender_err_t
mender_storage_exit(void) {

    FREE_AND_NULL(cached_artifact_name);

#ifdef CONFIG_MENDER_STORAGE_PARTITION_CUSTOM
    /* Only allocated dynamically in case of custom partition. */
    FREE_AND_NULL(flash_sectors);
#endif /* CONFIG_MENDER_STORAGE_PARTITION_CUSTOM */

    return MENDER_OK;
}
