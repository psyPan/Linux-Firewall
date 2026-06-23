#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/inet.h>

#define PROC_NAME "myfirewall"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Psy");
MODULE_DESCRIPTION("Simple Netfilter-based firewall with userspace control");

/* ---- Rule list ---- */
struct fw_rule {
    struct list_head list;
    __be32 ip;       /* IP stored in network byte order */
    int action;       /* 1 = BLOCK, 0 = ALLOW (just removes a block) */
};

static LIST_HEAD(rule_list);
static DEFINE_SPINLOCK(rule_lock);

static struct nf_hook_ops nfho;
static struct proc_dir_entry *proc_entry;

/* ---- Helper: check if IP is blocked ---- */
static int is_blocked(__be32 ip)
{
    struct fw_rule *rule;
    int blocked = 0;

    spin_lock(&rule_lock);
    list_for_each_entry(rule, &rule_list, list) {
        if (rule->ip == ip && rule->action == 1) {
            blocked = 1;
            break;
        }
    }
    spin_unlock(&rule_lock);
    return blocked;
}

/* ---- Helper: add or remove rule ---- */
static void add_rule(__be32 ip, int action)
{
    struct fw_rule *rule, *tmp;

    spin_lock(&rule_lock);
    /* remove any existing rule for this IP first */
    list_for_each_entry_safe(rule, tmp, &rule_list, list) {
        if (rule->ip == ip) {
            list_del(&rule->list);
            kfree(rule);
        }
    }
    spin_unlock(&rule_lock);

    if (action == 1) { /* only store BLOCK rules */
        rule = kmalloc(sizeof(*rule), GFP_KERNEL);
        if (!rule)
            return;
        rule->ip = ip;
        rule->action = action;

        spin_lock(&rule_lock);
        list_add(&rule->list, &rule_list);
        spin_unlock(&rule_lock);
    }
}

/* ---- Netfilter hook function ---- */
static unsigned int hook_func(void *priv, struct sk_buff *skb,
                               const struct nf_hook_state *state)
{
    struct iphdr *iph;

    if (!skb)
        return NF_ACCEPT;

    iph = ip_hdr(skb);
    if (!iph)
        return NF_ACCEPT;

    if (is_blocked(iph->saddr)) {
        printk(KERN_INFO "myfirewall: DROP packet from %pI4\n", &iph->saddr);
        return NF_DROP;
    }

    printk(KERN_INFO "myfirewall: ACCEPT packet from %pI4\n", &iph->saddr);
    return NF_ACCEPT;
}

/* ---- /proc write handler: parse user commands ---- */
static ssize_t proc_write(struct file *file, const char __user *ubuf,
                           size_t count, loff_t *ppos)
{
    char buf[64];
    char cmd[16];
    char ip_str[20];
    __be32 ip;

    if (count >= sizeof(buf))
        return -EINVAL;

    if (copy_from_user(buf, ubuf, count))
        return -EFAULT;

    buf[count] = '\0';

    if (sscanf(buf, "%15s %19s", cmd, ip_str) != 2) {
        printk(KERN_INFO "myfirewall: invalid input format\n");
        return -EINVAL;
    }

    ip = in_aton(ip_str); /* converts "x.x.x.x" string to __be32 */

    if (strncmp(cmd, "BLOCK", 5) == 0) {
        add_rule(ip, 1);
        printk(KERN_INFO "myfirewall: BLOCK rule added for %s\n", ip_str);
    } else if (strncmp(cmd, "ALLOW", 5) == 0) {
        add_rule(ip, 0);
        printk(KERN_INFO "myfirewall: ALLOW rule applied for %s\n", ip_str);
    } else {
        printk(KERN_INFO "myfirewall: unknown command %s\n", cmd);
        return -EINVAL;
    }

    return count;
}

/* ---- /proc read handler: show current rules ---- */
static ssize_t proc_read(struct file *file, char __user *ubuf,
                          size_t count, loff_t *ppos)
{
    struct fw_rule *rule;
    char buf[512];
    int len = 0;

    if (*ppos > 0)
        return 0;

    len += scnprintf(buf + len, sizeof(buf) - len, "Blocked IPs:\n");

    spin_lock(&rule_lock);
    list_for_each_entry(rule, &rule_list, list) {
        len += scnprintf(buf + len, sizeof(buf) - len, "%pI4\n", &rule->ip);
    }
    spin_unlock(&rule_lock);

    if (copy_to_user(ubuf, buf, len))
        return -EFAULT;

    *ppos = len;
    return len;
}

static const struct proc_ops fops = {
    .proc_read = proc_read,
    .proc_write = proc_write,
};

/* ---- Module init/exit ---- */
static int __init firewall_init(void)
{
    nfho.hook = hook_func;
    nfho.hooknum = NF_INET_PRE_ROUTING;
    nfho.pf = PF_INET;
    nfho.priority = NF_IP_PRI_FIRST;

    nf_register_net_hook(&init_net, &nfho);

    proc_entry = proc_create(PROC_NAME, 0666, NULL, &fops);
    if (!proc_entry) {
        nf_unregister_net_hook(&init_net, &nfho);
        return -ENOMEM;
    }

    printk(KERN_INFO "myfirewall: module loaded. Control via /proc/%s\n", PROC_NAME);
    return 0;
}

static void __exit firewall_exit(void)
{
    struct fw_rule *rule, *tmp;

    nf_unregister_net_hook(&init_net, &nfho);
    proc_remove(proc_entry);

    spin_lock(&rule_lock);
    list_for_each_entry_safe(rule, tmp, &rule_list, list) {
        list_del(&rule->list);
        kfree(rule);
    }
    spin_unlock(&rule_lock);

    printk(KERN_INFO "myfirewall: module unloaded.\n");
}

module_init(firewall_init);
module_exit(firewall_exit);