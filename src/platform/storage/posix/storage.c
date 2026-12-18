/**
 * @file      storage.c
 * @brief     Mender storage interface for Posix platform
 *
 * Copyright joelguittet and mender-mcu-client contributors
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
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include "alloc.h"
#include "log.h"
#include "storage.h"

/**
 * @brief Default storage path (working directory)
 */
#ifndef CONFIG_MENDER_STORAGE_PATH
#define CONFIG_MENDER_STORAGE_PATH ""
#endif /* CONFIG_MENDER_STORAGE_PATH */

/**
 * @brief NVS Files
 */
#define MENDER_STORAGE_NVS_PRIVATE_KEY     CONFIG_MENDER_STORAGE_PATH "key.der"
#define MENDER_STORAGE_NVS_PUBLIC_KEY      CONFIG_MENDER_STORAGE_PATH "pubkey.der"
#define MENDER_STORAGE_NVS_DEPLOYMENT_DATA CONFIG_MENDER_STORAGE_PATH "deployment-data.json"
#define MENDER_STORAGE_NVS_PROVIDES        CONFIG_MENDER_STORAGE_PATH "provides.txt"
#define MENDER_STORAGE_NVS_ARTICACT_NAME   CONFIG_MENDER_STORAGE_PATH "artifact_name.txt"
#define MENDER_STORAGE_DEPLOYMENT_LOGS     CONFIG_MENDER_STORAGE_PATH "deployment-logs.txt"

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
/**
 * @brief Maximum length of a stored deployment log message (excluding the terminating '\0')
 * @note Same limit as the other platform backends; longer messages are truncated.
 */
#define DEPL_LOGS_MAX_MSG_LEN 255

/**
 * @brief Mutex serializing access to the deployment logs file
 * @note Deployment log messages can be appended from any thread logging a warning or an error.
 *       The mutex is recursive because the visitor called by mender_storage_deployment_log_walk()
 *       can itself log an error, which appends to the deployment logs from the same thread.
 */
static pthread_mutex_t depl_logs_mutex;
static bool            depl_logs_mutex_initialized = false;
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

mender_err_t
mender_storage_init(void) {

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
    if (!depl_logs_mutex_initialized) {
        pthread_mutexattr_t attr;
        if (0 != pthread_mutexattr_init(&attr)) {
            mender_log_error("Unable to initialize deployment logs mutex attributes");
            return MENDER_FAIL;
        }
        int result = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        if (0 == result) {
            result = pthread_mutex_init(&depl_logs_mutex, &attr);
        }
        pthread_mutexattr_destroy(&attr);
        if (0 != result) {
            mender_log_error("Unable to initialize deployment logs mutex");
            return MENDER_FAIL;
        }
        depl_logs_mutex_initialized = true;
    }
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

    return MENDER_OK;
}

static mender_err_t
mender_storage_write_file(const char *file_path, const void *data, size_t data_length) {

    assert(NULL != file_path);
    assert(NULL != data);

    FILE *f = fopen(file_path, "wb");
    if (NULL == f) {
        mender_log_error("Unable to open file %s for writing", file_path);
        return MENDER_FAIL;
    }
    if (fwrite(data, sizeof(unsigned char), data_length, f) != data_length) {
        mender_log_error("Unable to write data to file %s", file_path);
        fclose(f);
        return MENDER_FAIL;
    }
    fclose(f);
    return MENDER_OK;
}

static mender_err_t
mender_storage_read_file(const char *file_path, void **data, size_t *data_length) {

    assert(NULL != file_path);
    assert(NULL != data);
    assert(NULL != data_length);

    FILE *f = fopen(file_path, "rb");
    if (NULL == f) {
        return MENDER_NOT_FOUND;
    }
    fseek(f, 0, SEEK_END);
    long length = ftell(f);
    if (length <= 0) {
        mender_log_info("File %s is empty or unavailable", file_path);
        fclose(f);
        return MENDER_NOT_FOUND;
    }
    *data_length = (size_t)length;
    fseek(f, 0, SEEK_SET);
    *data = mender_malloc(*data_length + 1);
    if (NULL == *data) {
        mender_log_error("Unable to allocate memory");
        fclose(f);
        return MENDER_FAIL;
    }
    /* Set last byte to \0 */
    ((unsigned char *)*data)[*data_length] = '\0';
    if (fread(*data, sizeof(unsigned char), *data_length, f) != *data_length) {
        mender_log_error("Unable to read data from file %s", file_path);
        mender_free(*data);
        fclose(f);
        return MENDER_FAIL;
    }
    fclose(f);
    return MENDER_OK;
}

mender_err_t
mender_storage_set_authentication_keys(unsigned char *private_key, size_t private_key_length, unsigned char *public_key, size_t public_key_length) {

    assert(NULL != private_key);
    assert(NULL != public_key);

    if (MENDER_OK != mender_storage_write_file(MENDER_STORAGE_NVS_PRIVATE_KEY, private_key, private_key_length)) {
        return MENDER_FAIL;
    }
    if (MENDER_OK != mender_storage_write_file(MENDER_STORAGE_NVS_PUBLIC_KEY, public_key, public_key_length)) {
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

    if (MENDER_OK != mender_storage_read_file(MENDER_STORAGE_NVS_PRIVATE_KEY, (void **)private_key, private_key_length)) {
        return MENDER_NOT_FOUND;
    }
    if (MENDER_OK != mender_storage_read_file(MENDER_STORAGE_NVS_PUBLIC_KEY, (void **)public_key, public_key_length)) {
        mender_free(*private_key);
        *private_key        = NULL;
        *private_key_length = 0;
        return MENDER_NOT_FOUND;
    }
    return MENDER_OK;
}

mender_err_t
mender_storage_delete_authentication_keys(void) {

    /* Erase keys */
    if ((0 != unlink(MENDER_STORAGE_NVS_PRIVATE_KEY)) || (0 != unlink(MENDER_STORAGE_NVS_PUBLIC_KEY))) {
        mender_log_error("Unable to erase authentication keys");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

mender_err_t
mender_storage_set_deployment_data(const char *deployment_data) {
    assert(NULL != deployment_data);
    size_t deployment_data_length = strlen(deployment_data);

    if (MENDER_OK != mender_storage_write_file(MENDER_STORAGE_NVS_DEPLOYMENT_DATA, deployment_data, deployment_data_length)) {
        return MENDER_FAIL;
    }
    return MENDER_OK;
}

mender_err_t
mender_storage_get_deployment_data(char **deployment_data) {
    assert(NULL != deployment_data);

    size_t deployment_data_length;
    if (MENDER_OK != mender_storage_read_file(MENDER_STORAGE_NVS_DEPLOYMENT_DATA, (void **)deployment_data, &deployment_data_length)) {
        return MENDER_NOT_FOUND;
    }
    return MENDER_OK;
}

mender_err_t
mender_storage_delete_deployment_data(void) {

    /* Delete deployment data */
    if (0 != unlink(MENDER_STORAGE_NVS_DEPLOYMENT_DATA)) {
        mender_log_error("Unable to delete deployment data");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
/*
 * Deployment logs are stored in a file as a sequence of records, each record being
 * a message terminated by '\0'. Messages are truncated to DEPL_LOGS_MAX_MSG_LEN
 * characters when appended. There is no limit on the size of the file, it is
 * deleted by mender_storage_deployment_log_clear(). All access to the file is
 * serialized by depl_logs_mutex.
 */

mender_err_t
mender_storage_deployment_log_append(const char *msg, size_t msg_size) {
    assert(NULL != msg);
    assert(depl_logs_mutex_initialized);

    /* msg_size counts the terminating '\0', mirroring the other platform backends. */
    const size_t len = (msg_size > 0) ? strnlen(msg, MIN(msg_size - 1, (size_t)DEPL_LOGS_MAX_MSG_LEN)) : 0;

    if (0 != pthread_mutex_lock(&depl_logs_mutex)) {
        mender_log_error("Unable to lock deployment logs mutex");
        return MENDER_FAIL;
    }

    mender_err_t ret = MENDER_OK;
    FILE        *f   = fopen(MENDER_STORAGE_DEPLOYMENT_LOGS, "ab");
    if (NULL == f) {
        mender_log_error("Unable to open file %s for writing: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
        ret = MENDER_FAIL;
        goto END;
    }
    if (((len > 0) && (len != fwrite(msg, sizeof(char), len, f))) || (EOF == fputc('\0', f))) {
        mender_log_error("Unable to write deployment log message to file %s: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
        fclose(f);
        ret = MENDER_FAIL;
        goto END;
    }
    if (0 != fclose(f)) {
        mender_log_error("Unable to write deployment log message to file %s: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
        ret = MENDER_FAIL;
    }

END:
    pthread_mutex_unlock(&depl_logs_mutex);

    return ret;
}

mender_err_t
mender_storage_deployment_log_walk(MenderDeploymentLogVisitor visitor_fn, void *ctx) {
    assert(NULL != visitor_fn);
    assert(depl_logs_mutex_initialized);

    if (0 != pthread_mutex_lock(&depl_logs_mutex)) {
        mender_log_error("Unable to lock deployment logs mutex");
        return MENDER_FAIL;
    }

    mender_err_t ret = MENDER_OK;
    FILE        *f   = fopen(MENDER_STORAGE_DEPLOYMENT_LOGS, "r");
    if (NULL == f) {
        if (ENOENT != errno) {
            mender_log_error("Unable to open file %s for reading: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
            ret = MENDER_FAIL;
        }
        /* else no deployment logs stored */
        goto END;
    }

    /* Room for the message and the terminating '\0' */
    char   msg[DEPL_LOGS_MAX_MSG_LEN + 1];
    size_t len = 0;
    int    c;
    while (EOF != (c = fgetc(f))) {
        if ('\0' == c) {
            msg[len] = '\0';
            visitor_fn(msg, ctx);
            len = 0;
        } else if (len < DEPL_LOGS_MAX_MSG_LEN) {
            msg[len++] = (char)c;
        }
        /* else record longer than expected (not written by us), drop the excess */
    }

    if (ferror(f)) {
        mender_log_error("Unable to read deployment logs from file %s: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
        ret = MENDER_FAIL;
    } else if (len > 0) {
        /* Unterminated record at the end of the file (interrupted write), report it regardless */
        msg[len] = '\0';
        visitor_fn(msg, ctx);
    }
    fclose(f);

END:
    pthread_mutex_unlock(&depl_logs_mutex);

    return ret;
}

mender_err_t
mender_storage_deployment_log_clear(void) {
    assert(depl_logs_mutex_initialized);

    if (0 != pthread_mutex_lock(&depl_logs_mutex)) {
        mender_log_error("Unable to lock deployment logs mutex");
        return MENDER_FAIL;
    }

    mender_err_t ret = MENDER_OK;
    if ((0 != unlink(MENDER_STORAGE_DEPLOYMENT_LOGS)) && (ENOENT != errno)) {
        mender_log_error("Unable to delete deployment logs file %s: %s", MENDER_STORAGE_DEPLOYMENT_LOGS, strerror(errno));
        ret = MENDER_FAIL;
    }

    pthread_mutex_unlock(&depl_logs_mutex);

    return ret;
}
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

#ifdef CONFIG_MENDER_FULL_PARSE_ARTIFACT
#ifdef CONFIG_MENDER_PROVIDES_DEPENDS

mender_err_t
mender_storage_set_provides(mender_key_value_list_t *provides) {
    assert(NULL != provides);

    char *provides_str = NULL;
    if (MENDER_OK != mender_utils_key_value_list_to_string(provides, &provides_str)) {
        return MENDER_FAIL;
    }
    size_t provides_str_length = strlen(provides_str);

    if (MENDER_OK != mender_storage_write_file(MENDER_STORAGE_NVS_PROVIDES, provides_str, provides_str_length)) {
        mender_free(provides_str);
        return MENDER_FAIL;
    }
    mender_free(provides_str);
    return MENDER_OK;
}

mender_err_t
mender_storage_get_provides(mender_key_value_list_t **provides) {

    assert(NULL != provides);

    char  *provides_str = NULL;
    size_t provides_length;
    if (MENDER_OK != mender_storage_read_file(MENDER_STORAGE_NVS_PROVIDES, (void **)&provides_str, &provides_length)) {
        return MENDER_NOT_FOUND;
    }
    if (MENDER_OK != mender_utils_string_to_key_value_list(provides_str, provides)) {
        mender_log_error("Unable to parse provides");
        mender_free(provides_str);
        return MENDER_FAIL;
    }

    mender_free(provides_str);
    return MENDER_OK;
}

mender_err_t
mender_storage_delete_provides(void) {

    /* Delete provides */
    if (0 != unlink(MENDER_STORAGE_NVS_PROVIDES)) {
        mender_log_error("Unable to delete provides");
        return MENDER_FAIL;
    }

    return MENDER_OK;
}

#endif /*CONFIG_MENDER_FULL_PARSE_ARTIFACT*/
#endif /*CONFIG_MENDER_PROVIDES_DEPENDS*/

mender_err_t
mender_storage_set_artifact_name(const char *artifact_name) {

    assert(NULL != artifact_name);

    size_t artifact_name_str_length = strlen(artifact_name);

    if (MENDER_OK != mender_storage_write_file(MENDER_STORAGE_NVS_ARTICACT_NAME, artifact_name, artifact_name_str_length)) {
        return MENDER_FAIL;
    }
    return MENDER_OK;
}

mender_err_t
mender_storage_get_artifact_name(const char **artifact_name) {

    assert(NULL != artifact_name);

    size_t       artifact_name_length;
    mender_err_t ret = mender_storage_read_file(MENDER_STORAGE_NVS_ARTICACT_NAME, (void **)artifact_name, &artifact_name_length);
    if (MENDER_OK != ret) {
        if (MENDER_NOT_FOUND == ret) {

            /* Get the Artifact Name from the build, if set */
            if (strlen(CONFIG_MENDER_ARTIFACT_NAME) > 0) {
                *artifact_name = CONFIG_MENDER_ARTIFACT_NAME;
            } else {
                *artifact_name = "unknown";
            }
            return MENDER_OK;
        } else {
            mender_log_error("Unable to read artifact_name");
        }
    }

    return ret;
}

mender_err_t
mender_storage_exit(void) {

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
    if (depl_logs_mutex_initialized) {
        pthread_mutex_destroy(&depl_logs_mutex);
        depl_logs_mutex_initialized = false;
    }
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

    return MENDER_OK;
}
