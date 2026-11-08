"""Use the original PG host-network profile; preserve the first failed probe."""
import observe_environment as original

old="assert pg[0]['HostConfig']['PortBindings']['5432/tcp']==[{'HostIp':'127.0.0.1','HostPort':'15442'}]"
new="assert pg[0]['HostConfig']['NetworkMode']=='host' and pg[0]['Config']['Cmd'][:5]==['postgres','-p','15442','-c','listen_addresses=127.0.0.1']"
assert original.SCRIPT.count(old)==1
original.SCRIPT=original.SCRIPT.replace(old,new)

if __name__=='__main__':raise SystemExit(original.main())
