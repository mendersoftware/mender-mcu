/**
 * @file      log.c
 * @brief     Mender logging interface for Posix platform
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

#include <time.h>
#include "log.h"

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
#include <stdatomic.h>
#include "storage.h"

/**
 * @brief Whether warning and error messages are being saved to the deployment logs
 * @note Atomic because it is set by the client work thread and read by every thread logging
 */
static atomic_bool depl_logs_active = false;

/**
 * @brief Set while saving a message, to avoid recursion if saving it logs an error
 * @note Thread local so that only the recursion is prevented, not messages logged by other
 *       threads in the meantime (access to the storage is serialized by the storage itself)
 */
static _Thread_local bool depl_logs_saving = false;

/**
 * @brief Save a log message to the deployment logs
 * @note The message is formatted as "[<ISO8601 timestamp>] <<level>> <message>", as
 *       expected by append_depl_log_msg() (src/core/api.c)
 */
static void
depl_logs_save(const struct timespec *now, const char *level, const char *msg) {
    char      timestamp[32] = "";
    struct tm tm_info;
    if (NULL != gmtime_r(&now->tv_sec, &tm_info)) {
        size_t len = strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S", &tm_info);
        snprintf(timestamp + len, sizeof(timestamp) - len, ".%03ldZ", now->tv_nsec / 1000000L);
    }

    char line[320];
    int  written = snprintf(line, sizeof(line), "[%s] <%s> %s", timestamp, level, msg);
    if (written <= 0) {
        return;
    }

    /* A failure is already printed by the storage, nothing more to do about it here */
    depl_logs_saving = true;
    mender_storage_deployment_log_append(line, strlen(line) + 1);
    depl_logs_saving = false;
}
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

mender_err_t
mender_log_init(void) {

    /* Nothing to do */
    return MENDER_OK;
}

mender_err_t
mender_log_print(uint8_t level, const char *filename, const char *function, int line, char *format, ...) {

    (void)function;
    struct timespec now;
    char            log[256] = { 0 };

    /* Get time */
    clock_gettime(CLOCK_REALTIME, &now);

    /* Format message */
    va_list args;
    va_start(args, format);
    vsnprintf(log, sizeof(log), format, args);
    va_end(args);

    /* Switch depending log level */
    switch (level) {
        case MENDER_LOG_LEVEL_ERR:
            printf("[%ld] <err> %s (%d): %s\n", now.tv_sec, filename, line, log);
            break;
        case MENDER_LOG_LEVEL_WRN:
            printf("[%ld] <war> %s (%d): %s\n", now.tv_sec, filename, line, log);
            break;
        case MENDER_LOG_LEVEL_INF:
            printf("[%ld] <inf> %s (%d): %s\n", now.tv_sec, filename, line, log);
            break;
        case MENDER_LOG_LEVEL_DBG:
            printf("[%ld] <dbg> %s (%d): %s\n", now.tv_sec, filename, line, log);
            break;
        default:
            break;
    }

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
    /* Deployment logs only care about warnings and errors */
    if (atomic_load(&depl_logs_active) && !depl_logs_saving) {
        if (MENDER_LOG_LEVEL_ERR == level) {
            depl_logs_save(&now, "err", log);
        } else if (MENDER_LOG_LEVEL_WRN == level) {
            depl_logs_save(&now, "wrn", log);
        }
    }
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */

    return MENDER_OK;
}

mender_err_t
mender_log_exit(void) {

    /* Nothing to do */
    return MENDER_OK;
}

#ifdef CONFIG_MENDER_DEPLOYMENT_LOGS
mender_err_t
mender_deployment_logs_activate(void) {
    atomic_store(&depl_logs_active, true);
    return MENDER_OK;
}

mender_err_t
mender_deployment_logs_deactivate(void) {
    atomic_store(&depl_logs_active, false);
    return MENDER_OK;
}
#endif /* CONFIG_MENDER_DEPLOYMENT_LOGS */
