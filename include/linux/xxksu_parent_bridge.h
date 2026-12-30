#ifndef _LINUX_XXKSU_PARENT_BRIDGE_H
#define _LINUX_XXKSU_PARENT_BRIDGE_H
void xxksu_parent_reset_task(void);
void xxksu_parent_deny_task(void);
void xxksu_parent_finish_umount(void);
void xxksu_parent_post_fs_data(void);
void xxksu_parent_packages_changed(void);
void susfs_ksu_handle_cmd(unsigned int cmd, void __user **arg);
#endif
