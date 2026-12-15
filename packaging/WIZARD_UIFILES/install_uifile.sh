#!/bin/sh
# Packaged for both installation and upgrade. Do not output stored secrets.
set -eu
out=${SYNOPKG_TEMP_LOGFILE:?}
if [ -f /var/packages/SynoVPN/etc/config.json ]; then
    echo '[{"step_title":"保留 SynoVPN 配置","items":[{"desc":"已检测到配置，将沿用原有网关、用户组、证书和访问规则。升级会重启 VPN 服务，当前连接可能短暂中断。"}]}]' > "$out"
    exit 0
fi

PATH=/usr/syno/bin:/usr/syno/sbin:/sbin:/usr/sbin:/bin:/usr/bin
export PATH
{
    # Use the default interface, never guess a different LAN from a Docker bridge.
    ip -4 route show 2>/dev/null | awk '{print "route", $0}'
    ip -o -4 addr show scope global 2>/dev/null | awk '{print "addr", $2,$4}'
    awk '$1=="nameserver"{print "dns",$2}' /etc/resolv.conf 2>/dev/null || :
    awk -F= '$1=="admin_port_https"{gsub(/["[:space:]]/,"",$2);print "port",$2}' /etc/synoinfo.conf 2>/dev/null || :
    awk -F: '$3 ~ /^[0-9]+$/ && ($3>=100 || $1=="users" || $1=="administrators") && $1!="SynoVPN" {print "group",$3,$1}' /etc/group 2>/dev/null || :
} | awk '
function ipv4(s, a,i) {
    if(split(s,a,"[.]")!=4)return 0
    for(i=1;i<=4;i++)if(a[i]!~/^[0-9]+$/ || a[i]>255)return 0
    return 1
}
function number(s,a){split(s,a,"[.]");return ((a[1]*256+a[2])*256+a[3])*256+a[4]}
function dotted(n){return sprintf("%d.%d.%d.%d",int(n/16777216),int(n/65536)%256,int(n/256)%256,n%256)}
function network(s, a,size,base) {
    split(s,a,"/")
    if(!ipv4(a[1]) || a[2]!~/^[0-9]+$/ || a[2]<1 || a[2]>32)return ""
    size=2^(32-a[2]);base=int(number(a[1])/size)*size
    lo[++count]=base;hi[count]=base+size-1
    return dotted(base) "/" a[2]
}
function freepool(ip, i,n) {
    n=number(ip)
    for(i=1;i<=count;i++)if(n<=hi[i] && n+255>=lo[i])return 0
    return 1
}
function field(key,label,val) {
    printf "%s{\"key\":\"wizard_%s\",\"desc\":\"%s\",\"defaultValue\":\"%s\",\"validator\":{\"allowBlank\":false}}",sep,key,label,val
    sep=","
}
$1=="route" {
    if($2=="default" && !dev) {
        for(i=3;i<NF;i++)if($i=="dev")dev=$(i+1)
    } else if($2!="default")network(index($2,"/")?$2:$2 "/32")
}
$1=="addr" {
    net=network($3);split($3,a,"/")
    sub(/@.*/,"",$2)
    if(!lan && dev && $2==dev && net && a[2]>=8 && a[1]~/^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.])/){lan=a[1];cidr=net}
}
$1=="port" && $2~/^[0-9]+$/ && $2>=1 && $2<=65535 {port=$2}
$1=="dns" && !dns && ipv4($2) && $2!~/^(127|0)[.]/ {dns=$2}
$1=="group" && !seen[$2]++ {
    gid=$2;sub(/^group [0-9]+ /,"")
    if($0=="" || /[[:cntrl:],<>&"\\]/ || /^ | $/)next
    groups[++ng]=sprintf("{\"key\":\"wizard_gid_%s\",\"desc\":\"%s\",\"defaultValue\":false}",gid,$0)
}
END {
    for(i=0;i<256;i++){
        ip="10." ((77+i)%256) ".0.0"
        if(freepool(ip)){pool=ip "/24";break}
    }
    if(lan && port)origin="https://" lan ":" port
    print "[{\"step_title\":\"配置 SynoVPN 网关\",\"items\":[{\"desc\":\"请核对自动检测值，特别是多网卡环境。DSM 可仅在内网访问。需 Container Manager、IPv4 转发及 UDP 500/4500。首次安装需联网构建镜像。\"},{\"type\":\"textfield\",\"subitems\":["
    field("domain","公网 VPN 域名（不含协议和端口）","")
    field("origin","DSM 内网 HTTPS 地址（含端口，不含路径）",origin)
    field("routes","允许访问的内网 CIDR，多个用逗号分隔",cidr)
    field("dns","DNS IPv4 地址",dns)
    field("pool","VPN 地址池（不能与已有网络重叠）",pool)
    print "]}]},{\"step_title\":\"允许使用 VPN 的 DSM 用户组\",\"items\":[{\"desc\":\"至少选择一个本地组。users 通常包含全部普通用户，建议使用专用 VPN 组。\"},"
    if(ng){
        print "{\"type\":\"multiselect\",\"subitems\":["
        for(i=1;i<=ng;i++)printf "%s%s",(i>1?",":""),groups[i]
    }else{
        print "{\"type\":\"textfield\",\"subitems\":["
        sep="";field("groups","未读到本地组，请输入组名（逗号分隔）","")
    }
    print "]}]}]"
}' > "$out"
