//go:build linux

package bridge

import (
    "encoding/json"
    "reflect"
    "testing"
    "time"

    "github.com/dpsmpx/dppass/tools/xray/localdpi"
)

func portableFixture(t *testing.T, executor localdpi.ExecutorKind, now int64) *adaptiveNNWeights {
    t.Helper()
    w,err:=parseExecutorAdaptiveNN(generatedExecutorTestModel(t,executor,32),executor)
    if err!=nil {t.Fatal(err)}
    w.PortableContextBias=make([][]float64,9)
    w.PortableContextTrainedMillis=make([]int64,9)
    for i:=range w.PortableContextBias {w.PortableContextBias[i]=make([]float64,81)}
    w.PortableContextBias[0][9]=0.5
    w.PortableContextTrainedMillis[0]=now
    return w
}

func TestPortableContextAdmissionAndExpiry(t *testing.T) {
    const now int64=1000
    for _,executor:=range []localdpi.ExecutorKind{localdpi.VPNSocket,localdpi.RootSocket} {
        w:=portableFixture(t,executor,now)
        if err:=validatePortableContext(w,executor);err!=nil {t.Fatal(err)}
        for count:=0;count<=4;count++ {
            w.ContextObservations[0]=count
            want:=0.0
            if count==4 {want=0.5}
            if got:=portableContextScore(w,"example.test",1,false,1,now);got!=want {t.Fatal(count,got,want)}
        }
        if got:=portableContextScore(w,"example.test",1,false,1,now+portableContextMaxAgeMillis);got!=0.5 {t.Fatal("boundary",got)}
        for _,clock:=range []int64{now-1,now+portableContextMaxAgeMillis+1} {
            if got:=portableContextScore(w,"example.test",1,false,1,clock);got!=0 {t.Fatal("invalid clock",got)}
        }
        w.ContextObservations[3]=9
        if got:=portableContextScore(w,"example.test",1,false,2,now);got!=0 {t.Fatal("cross-context",got)}
        raw,err:=json.Marshal(w)
        if err!=nil {t.Fatal(err)}
        restored,err:=parseExecutorAdaptiveNN(raw,executor)
        if err!=nil || !reflect.DeepEqual(restored.PortableContextBias,w.PortableContextBias) {t.Fatal("round trip",err)}
    }
}

func TestPortableContextStrictExecutorAndMetadata(t *testing.T) {
    for _,mutation:=range []func(*adaptiveNNWeights){
        func(w *adaptiveNNWeights){w.PortableContextTrainedMillis=nil},
        func(w *adaptiveNNWeights){w.PortableContextTrainedMillis[0]=0},
        func(w *adaptiveNNWeights){w.PortableContextBias[0][13]=0.5},
        func(w *adaptiveNNWeights){w.PortableContextBias[0][9]=1.01},
        func(w *adaptiveNNWeights){w.PortableContextBias[0]=nil},
        func(w *adaptiveNNWeights){w.PortableContextBias[0][72]=0.5},
    } {
        w:=portableFixture(t,localdpi.VPNSocket,1000)
        mutation(w)
        raw,err:=json.Marshal(w)
        if err!=nil {t.Fatal(err)}
        if _,err:=parseAdaptiveNN(raw);err==nil {t.Fatal("accepted invalid residual")}
    }
    root:=portableFixture(t,localdpi.RootSocket,1000)
    root.PortableContextBias[2][72]=0.5
    root.PortableContextTrainedMillis[2]=1000
    raw,_:=json.Marshal(root)
    if _,err:=parseExecutorAdaptiveNN(raw,localdpi.RootSocket);err==nil {t.Fatal("ROOT QUIC admitted")}
}

func TestPortableContextDoesNotTrainImportedResidual(t *testing.T) {
    w:=portableFixture(t,localdpi.VPNSocket,time.Now().UnixMilli())
    raw,_:=json.Marshal(w)
    plain,err:=parseAdaptiveNN(raw)
    if err!=nil {t.Fatal(err)}
    plain.PortableContextBias=nil
    plain.PortableContextTrainedMillis=nil
    a,b:=adaptiveNeural{weights:w,network:1},adaptiveNeural{weights:plain,network:1}
    w.ContextObservations[0]=4
    plain.ContextObservations[0]=4
    a.learnObservationAtIndex("example.test",1,adaptivePayloadThreshold,false)
    b.learnObservationAtIndex("example.test",1,adaptivePayloadThreshold,false)
    if !reflect.DeepEqual(w.ContextBias,plain.ContextBias) {t.Fatal("prior contaminated gradients")}
    if w.PortableContextBias[0][9]!=0.5 {t.Fatal("prior mutated")}
    restored,err:=parseAdaptiveNN(a.export())
    if err!=nil || restored.PortableContextBias[0][9]!=0.5 {t.Fatal("lost prior",err)}
}
