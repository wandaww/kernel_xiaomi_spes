// SPDX-License-Identifier: GPL-2.0
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/security.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/thread_info.h>
#include <linux/workqueue.h>
#include <linux/susfs.h>
#include <linux/susfs_def.h>
#include <linux/xxksu_parent_bridge.h>

extern struct work_struct susfs_extra_works;
extern bool is_ksu_domain(void);

bool susfs_is_current_ksu_domain(void)
{
	return is_ksu_domain();
}

void susfs_ksu_handle_cmd(unsigned int cmd, void __user **arg)
{
	switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER: susfs_set_priority_uid_filter(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	case CMD_SUSFS_ADD_SUS_PATH: susfs_add_sus_path(arg); break;
	case CMD_SUSFS_ADD_SUS_PATH_LOOP: susfs_add_sus_path_loop(arg); break;
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER: susfs_set_sus_path_uid_filter(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS: susfs_set_hide_sus_mnts_for_non_su_procs(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY: susfs_add_sus_kstat(arg); break;
	case CMD_SUSFS_UPDATE_SUS_KSTAT: susfs_update_sus_kstat(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	case CMD_SUSFS_SET_UNAME: susfs_set_uname(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
	case CMD_SUSFS_ENABLE_LOG: susfs_enable_log(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG: susfs_set_cmdline_or_bootconfig(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
	case CMD_SUSFS_ADD_OPEN_REDIRECT: susfs_add_open_redirect(arg); break;
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	case CMD_SUSFS_ADD_SUS_MAP: susfs_add_sus_map(arg); break;
#endif
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING: susfs_set_avc_log_spoofing(arg); break;
	case CMD_SUSFS_SHOW_ENABLED_FEATURES: susfs_get_enabled_features(arg); break;
	case CMD_SUSFS_SHOW_VARIANT: susfs_show_variant(arg); break;
	case CMD_SUSFS_SHOW_VERSION: susfs_show_version(arg); break;
	}
}

void xxksu_parent_reset_task(void)
{
	susfs_clear_current_proc_no_su();
	susfs_clear_current_proc_umounted();
	susfs_clear_current_proc_umounted_for_zygote_next();
}

void xxksu_parent_deny_task(void) { susfs_set_current_proc_no_su(); }

void xxksu_parent_finish_umount(void)
{
	susfs_set_current_proc_umounted();
	schedule_work(&susfs_extra_works);
}

/* dipakai security/selinux/avc.c untuk menyamarkan log AVC */
u32 susfs_ksu_sid;
u32 susfs_priv_app_sid;

static void susfs_ksu_set_sid(const char *ctx, u32 *sid)
{
	security_secctx_to_secid(ctx, strlen(ctx), sid);
}

void xxksu_parent_post_fs_data(void)
{
	susfs_ksu_set_sid("u:r:ksu:s0", &susfs_ksu_sid);
	susfs_ksu_set_sid("u:r:priv_app:s0:c512,c768", &susfs_priv_app_sid);
	susfs_start_sdcard_monitor_fn();
}

void xxksu_parent_packages_changed(void)
{
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	susfs_parse_priority_app_strings();
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	susfs_parse_sus_path_app_strings();
#endif
}

static int __init susfs_ksu_glue_init(void)
{
	susfs_init();
	return 0;
}
late_initcall(susfs_ksu_glue_init);
