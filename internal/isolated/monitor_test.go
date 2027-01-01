package isolated

import (
 "net/netip"
 "testing"
 "testing/synctest"
 "time"
)

func TestSharedRouteLoop(t *testing.T){
 for _,mode:=range []string{"outage","recovery","rollover","custom"}{
 t.Run(mode,func(t *testing.T){
 synctest.Test(t,func(t *testing.T){
 c,f,_:=fixture(t,10,false)
 must(t,c.Drain(t.Context()))
 c.now=time.Now
 f.clock=time.Now
 if mode=="custom" {c.limits.OutageTimeout=77*time.Second}
 must(t,c.Release(t.Context()))
 done:=make(chan struct{})
 defer close(done)
 for range 10 {
 r,err:=c.Reserve(t.Context(),WorkflowClass{})
 must(t,err)
 go func(){c.Run(t.Context(),r.Binding,done,time.Second)}()
 }
 synctest.Wait()
 if f.links!=10 {t.Fatal("missing workers",f.links)}
 reads:=f.reads
 start:=time.Now()
 time.Sleep(30*time.Second)
 synctest.Wait()
 if f.reads!=reads+1 || !c.prefix.Observed.Equal(start.Add(30*time.Second)){t.Fatal("one unchanged observation expected",f.reads-reads)}
 last:=c.prefix.Observed
 f.fail="route"
 time.Sleep(30*time.Second)
 synctest.Wait()
 if c.Desired(10)!=0 || f.stops!=0 || c.prefix.Observed!=last {t.Fatal("outage did not suspend only admissions")}
 switch mode {
 case "recovery":
 f.fail=""
 time.Sleep(30*time.Second)
 synctest.Wait()
 if c.Desired(10)!=10 || f.stops!=0 || !c.prefix.Observed.After(last){t.Fatal("recovery")}
 time.Sleep(250*time.Second)
 synctest.Wait()
 if f.stops!=0 {t.Fatal("obsolete deadline")}
 return
 case "rollover":
 f.fail=""
 f.route.Network=netip.MustParsePrefix("2600:abcd:43::/64")
 time.Sleep(30*time.Second)
 default:
 budget:=300*time.Second
 if mode=="custom"{budget=77*time.Second}
 time.Sleep(budget-31*time.Second)
 synctest.Wait()
 if f.stops!=0 {t.Fatal("early retirement")}
 time.Sleep(time.Second)
 }
 synctest.Wait()
 if f.stops!=10 || c.enabled {t.Fatal("not isolated at deadline or rollover",f.stops)}
 time.Sleep(time.Second)
 synctest.Wait()
 if len(c.slots)!=0 || c.routes.users!=0 {t.Fatal("cleanup or poll loop leaked")}
 reads=f.reads
 time.Sleep(time.Minute)
 synctest.Wait()
 if f.reads!=reads {t.Fatal("idle polling")}
 })
 })
 }
}

func TestRouteAdmission(t *testing.T) {
 c,f,j:=fixture(t,2,true)
 r,err:=c.Reserve(t.Context(),j)
 must(t,err)
 before:=f.reads
 must(t,c.admit(t.Context(),r.Binding))
 if f.reads!=before+3 || f.deliveries!=1 {t.Fatal("need connect, mint and delivery reads")}
 for _,fault:=range []string{"route","stale","interface"}{
 f.now=f.now.Add(time.Second)
 f.fail=fault
 if fault=="interface"{f.route.Interface="other"}
 if _,err:=c.Reserve(t.Context(),j);err==nil || c.Desired(1)!=0 {t.Fatal(fault)}
 must(t,c.check(t.Context(),c.lookup(r.Binding),false,true))
 }
 f.route.Interface="r0"
 f.fail=""
 _,err=c.refresh(t.Context())
 must(t,err)
 if c.Desired(1)!=1{t.Fatal("unchanged recovery")}
 must(t,c.Drain(t.Context()))
}

func TestGuestMismatchIsLocal(t *testing.T){
 for _,fault:=range []string{"address","link-local"}{
 c,f,j:=fixture(t,2,false)
 a,err:=c.Reserve(t.Context(),j)
 must(t,err)
 must(t,c.admit(t.Context(),a.Binding))
 b,err:=c.Reserve(t.Context(),j)
 must(t,err)
 f.fail=fault
 if c.admit(t.Context(),b.Binding)==nil || f.stops!=1 || c.Desired(1)!=1{t.Fatal(fault)}
 must(t,c.check(t.Context(),c.lookup(a.Binding),false,true))
 must(t,c.Drain(t.Context()))
 }
}
