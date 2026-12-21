//go:build linux || windows

// Command jni — библиотека libdppassxray (D-25): мост tools/xray/bridge
// для JVM через JNI. Собирается `go build -buildmode=c-shared`
// (tools/xray/native.py): для Android — из NDK, для хоста — с jni.h из JDK,
// и тогда тот же код проверяет XrayJniTest в JVM хоста.
//
// Договор с Kotlin — объект engine.xray.XrayJni:
//   - строки идут байтами UTF-8, а не jstring: JNI отдаёт строки в
//     модифицированном UTF-8, и символы вне BMP в тексте ядра или в
//     конфигурации исказились бы;
//   - ответ — массив байтов: первый байт — статус (0 — успех, 5 — успех
//     неполной проверки, иначе bridge.Kind), остальное — текст ошибки ядра
//     (с возможными секретами; редактирует вызывающий);
//   - защитник — объект com.dpsmpx.dppass.engine.SocketProtector: метод
//     protect(int) зовётся из потоков Go, исключение в нём — отказ;
//   - проба DNS (D-32) отвечает своим форматом: исход (bridge.ProbeOutcome),
//     время до ответа в мс и число пришедших байт — по 4 байта, старшим
//     вперёд, — затем текст ошибки;
//   - замер через туннель (D-61): исход (bridge.ProbeOutcome), число пингов
//     (1 байт), время каждого в мкс (по 4 байта), пришедшие байты загрузки
//     (8 байт), её время в мкс (4 байта) и время последнего байта от её
//     начала в мкс (4 байта) — старшим вперёд, — затем текст ошибки;
//   - сопоставление с геоданными (D-27): вид (bridge.GeoKind), код и
//     значение — имя байтами UTF-8 или адрес 4 или 16 байт; ответ успеха —
//     статус 0 и байт 1 (попадает) или 0 (нет), отказа — как у остальных;
//   - учёт соединений (D-106): снимок — текст UTF-8, строки через перевод
//     строки; первая — «v1», включён ли учёт (1 или 0) и сколько не учтено,
//     через табуляцию; остальные — строки bridge.ConnSnapshot.
package main

/*
#include <jni.h>
#include <stdlib.h>

// AttachCurrentThread у JDK принимает void**, у NDK — JNIEnv**.
#ifdef __ANDROID__
#define DPPASS_ENV(e) (e)
#else
#define DPPASS_ENV(e) ((void **)(e))
#endif

static JavaVM *dppass_vm;
static jmethodID dppass_protect_id;

static jbyteArray dppass_new_bytes(JNIEnv *env, const void *p, jsize n) {
	jbyteArray a = (*env)->NewByteArray(env, n);
	if (a != NULL && n > 0) {
		(*env)->SetByteArrayRegion(env, a, 0, n, (const jbyte *)p);
	}
	return a;
}

static jsize dppass_length(JNIEnv *env, jbyteArray a) {
	return a == NULL ? -1 : (*env)->GetArrayLength(env, a);
}

static void dppass_read_bytes(JNIEnv *env, jbyteArray a, jsize n, void *out) {
	(*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)out);
}

static jlongArray dppass_new_longs(JNIEnv *env, jlong a, jlong b) {
	jlongArray r = (*env)->NewLongArray(env, 2);
	if (r != NULL) {
		jlong v[2] = {a, b};
		(*env)->SetLongArrayRegion(env, r, 0, 2, v);
	}
	return r;
}

// Глобальная ссылка на защитника; NULL — не вышло (исключение снято).
static jobject dppass_hold_protector(JNIEnv *env, jobject p) {
	if (dppass_vm == NULL && (*env)->GetJavaVM(env, &dppass_vm) != JNI_OK) {
		return NULL;
	}
	if (dppass_protect_id == NULL) {
		jclass cls = (*env)->FindClass(env, "com/dpsmpx/dppass/engine/SocketProtector");
		if (cls == NULL) {
			(*env)->ExceptionClear(env);
			return NULL;
		}
		dppass_protect_id = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
		(*env)->DeleteLocalRef(env, cls);
		if (dppass_protect_id == NULL) {
			(*env)->ExceptionClear(env);
			return NULL;
		}
	}
	return (*env)->NewGlobalRef(env, p);
}

// Resolve the callback on the initiating Java thread. The method ID
// lives as long as the corresponding global object reference.
static jmethodID dppass_relay_bound_method(JNIEnv *env, jobject ref) {
    jclass cls = (*env)->GetObjectClass(env, ref);
    if (cls == NULL) {
        (*env)->ExceptionClear(env);
        return NULL;
    }
    jmethodID method = (*env)->GetMethodID(env, cls, "relaySocketBound", "(I)Z");
    (*env)->DeleteLocalRef(env, cls);
    if (method == NULL) (*env)->ExceptionClear(env);
    return method;
}

static int dppass_relay_bound(jobject p, jmethodID method, int port) {
    JNIEnv *env = NULL;
    int attached = 0;
    jint st = (*dppass_vm)->GetEnv(dppass_vm, (void **)&env, JNI_VERSION_1_6);
    if (st == JNI_EDETACHED) {
        if ((*dppass_vm)->AttachCurrentThread(dppass_vm, DPPASS_ENV(&env), NULL) != JNI_OK) return 0;
        attached = 1;
    } else if (st != JNI_OK) return 0;
    jboolean ok = (*env)->CallBooleanMethod(env, p, method, (jint)port);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    if (attached) (*dppass_vm)->DetachCurrentThread(dppass_vm);
    return ok == JNI_TRUE;
}

static void dppass_release(JNIEnv *env, jobject ref) {
	(*env)->DeleteGlobalRef(env, ref);
}

// Вызов из потока Go: поток присоединяется к JVM на время вызова.
// Любой сбой — отказ: незащищённый сокет мост делает непригодным.
static int dppass_protect(jobject p, int fd) {
	JNIEnv *env = NULL;
	int attached = 0;
	jint st = (*dppass_vm)->GetEnv(dppass_vm, (void **)&env, JNI_VERSION_1_6);
	if (st == JNI_EDETACHED) {
		if ((*dppass_vm)->AttachCurrentThread(dppass_vm, DPPASS_ENV(&env), NULL) != JNI_OK) {
			return 0;
		}
		attached = 1;
	} else if (st != JNI_OK) {
		return 0;
	}
	jboolean ok = (*env)->CallBooleanMethod(env, p, dppass_protect_id, (jint)fd);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		ok = JNI_FALSE;
	}
	if (attached) {
		(*dppass_vm)->DetachCurrentThread(dppass_vm);
	}
	return ok == JNI_TRUE;
}
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/dpsmpx/dppass/tools/xray/bridge"
	"github.com/dpsmpx/dppass/tools/xray/zapret2"
)

// Статусы ответа: 0 и 5 — успех; остальные — bridge.Kind.
const (
	statusOK      = 0
	statusPartial = 5
)

// Ссылки JNI (jobject и производные) cgo представляет числом (uintptr),
// поэтому «нет ссылки» — 0, а не nil.

// Each Java reference has its own irreversible callback gate. A stale
// native owner cannot enter JNI after retirement, even if Close failed.
type jvmProtector struct {
	ref C.jobject
	gate bridge.CallbackGate
}

func (p *jvmProtector) Protect(fd int) bool {
	return p.gate.Invoke(func() bool { return C.dppass_protect(p.ref, C.int(fd)) != 0 })
}

// Called only by the lifecycle owner under jmu, exactly once per ref.
func (p *jvmProtector) release(env *C.JNIEnv) {
	p.gate.Retire()
	C.dppass_release(env, p.ref)
}

type jvmRelayProtector struct {
    *jvmProtector
    port uint16
    bound C.jmethodID
}

func (p jvmRelayProtector) RelayPort() uint16 { return p.port }
func (p jvmRelayProtector) RelaySocketBound(port uint16) bool {
    return p.gate.Invoke(func() bool { return C.dppass_relay_bound(p.ref, p.bound, C.int(port)) != 0 })
}

var (
	jmu     sync.Mutex
	session *jvmProtector
)

func main() {}

func bytesOf(env *C.JNIEnv, a C.jbyteArray) []byte {
	n := C.dppass_length(env, a)
	if n <= 0 {
		return nil
	}
	b := make([]byte, int(n))
	C.dppass_read_bytes(env, a, n, unsafe.Pointer(&b[0]))
	return b
}

func newBytes(env *C.JNIEnv, b []byte) C.jbyteArray {
	if len(b) == 0 {
		return C.dppass_new_bytes(env, nil, 0)
	}
	return C.dppass_new_bytes(env, unsafe.Pointer(&b[0]), C.jsize(len(b)))
}

func status(env *C.JNIEnv, code byte, text string) C.jbyteArray {
	return newBytes(env, append([]byte{code}, text...))
}

func statusOf(env *C.JNIEnv, err error) C.jbyteArray {
	if err == nil {
		return status(env, statusOK, "")
	}
	var be *bridge.Error
	if errors.As(err, &be) {
		return status(env, byte(be.Kind), be.Error())
	}
	return status(env, byte(bridge.KindStart), err.Error())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeVersion
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeVersion(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
	return newBytes(env, []byte(bridge.Version()))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetAssetDir
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetAssetDir(env *C.JNIEnv, _ C.jclass, dir C.jbyteArray) C.jbyteArray {
	return statusOf(env, bridge.SetAssetDir(string(bytesOf(env, dir))))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2Planner
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2Planner(env *C.JNIEnv, _ C.jclass, path C.jbyteArray) C.jbyteArray {
    return statusOf(env, zapret2.SetPlannerSocket(string(bytesOf(env, path))))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2AdaptiveHosts
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2AdaptiveHosts(env *C.JNIEnv, _ C.jclass, hosts C.jbyteArray) C.jbyteArray {
    return statusOf(env, bridge.ConfigureZapret2AdaptiveHosts(string(bytesOf(env, hosts))))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2NeuralModel
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2NeuralModel(env *C.JNIEnv, _ C.jclass, model C.jbyteArray) C.jbyteArray {
    // Size/dimensions are independently validated by Go. Never execute code.
    return statusOf(env, bridge.ConfigureZapret2NeuralModel(bytesOf(env, model)))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDPTSGeneration
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDPTSGeneration(env *C.JNIEnv, _ C.jclass) C.jlong {
    return C.jlong(bridge.DPTSGeneration())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTrainZapret2NeuralFromDPTS
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTrainZapret2NeuralFromDPTS(env *C.JNIEnv, _ C.jclass, network C.jbyteArray, methods C.jbyteArray, generation C.jlong) C.jbyteArray {
    return statusOf(env, bridge.TrainZapret2NeuralFromDPTS(
        string(bytesOf(env, network)), string(bytesOf(env, methods)), int64(generation)))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeAckZapret2NeuralModel
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeAckZapret2NeuralModel(env *C.JNIEnv, _ C.jclass, model C.jbyteArray) C.jbyteArray {
    return statusOf(env, bridge.AcknowledgeZapret2NeuralModel(bytesOf(env, model)))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTrainRootSocketModel
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTrainRootSocketModel(env *C.JNIEnv, _ C.jclass, model C.jbyteArray, network C.jbyteArray, batch C.jbyteArray) C.jbyteArray {
    if C.dppass_length(env, model) > 1<<20 || C.dppass_length(env, network) > 6 ||
        C.dppass_length(env, batch) > 128*11 {
        return status(env, byte(bridge.KindContract), "ROOT socket training input exceeds budget")
    }
    snapshot, err := bridge.TrainRootSocketModel(bytesOf(env, model), string(bytesOf(env, network)), bytesOf(env, batch))
    if err != nil { return statusOf(env, err) }
    return newBytes(env, append([]byte{statusOK}, snapshot...))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeRankRootSocketModel
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeRankRootSocketModel(env *C.JNIEnv, _ C.jclass, model C.jbyteArray) C.jint {
    if C.dppass_length(env, model) > 1<<20 {
        return -1
    }
    rank, err := bridge.RankRootSocketModel(bytesOf(env, model))
    if err != nil {
        return -1
    }
    return C.jint(rank)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSnapshotZapret2NeuralModel
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSnapshotZapret2NeuralModel(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
    return newBytes(env, bridge.ExportZapret2NeuralModel())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2NeuralNetwork
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetZapret2NeuralNetwork(env *C.JNIEnv, _ C.jclass, network C.jbyteArray) C.jbyteArray {
    return statusOf(env, bridge.ConfigureZapret2NeuralNetwork(string(bytesOf(env, network))))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeValidate
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeValidate(env *C.JNIEnv, _ C.jclass, config C.jbyteArray) C.jbyteArray {
	full, err := bridge.Validate(bytesOf(env, config))
	if err == nil && !full {
		return status(env, statusPartial, "")
	}
	return statusOf(env, err)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStart
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStart(
	env *C.JNIEnv, _ C.jclass, config C.jbyteArray, tunFd C.jint, tunMtu C.jint, protector C.jobject,
) C.jbyteArray {
	return startOrdinary(env, config, tunFd, tunMtu, protector, nil, 0)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartWithServiceAdmission
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartWithServiceAdmission(
	env *C.JNIEnv, _ C.jclass, config C.jbyteArray, tunFd C.jint, tunMtu C.jint, protector C.jobject, policy C.jbyteArray,
) C.jbyteArray {
	if n := C.dppass_length(env, policy); n <= 0 || n > 2*1024*1024 {
		return status(env, byte(bridge.KindConfig), "service firewall: invalid initial policy size")
	}
	return startOrdinary(env, config, tunFd, tunMtu, protector, bytesOf(env, policy), 0)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartPersonalRelay
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartPersonalRelay(
    env *C.JNIEnv, _ C.jclass, config C.jbyteArray, tunFd C.jint, tunMtu C.jint, protector C.jobject, port C.jint,
) C.jbyteArray {
    if runtime.GOOS == "windows" || protector == 0 || port < 1024 || port > 65535 ||
        C.dppass_length(env, config) <= 0 || C.dppass_length(env, config) > 4*1024*1024 {
        return status(env, byte(bridge.KindContract), "personal relay unavailable or invalid parameters")
    }
    return startOrdinary(env, config, tunFd, tunMtu, protector, nil, uint16(port))
}

// startOrdinary owns the JNI protector reference under the existing
// lifecycle mutex. A rejected initial snapshot never uses plain Start.
func startOrdinary(env *C.JNIEnv, config C.jbyteArray, tunFd C.jint, tunMtu C.jint, protector C.jobject, initial []byte, relayPort uint16) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker != nil || bridge.Occupied() {
		return status(env, byte(bridge.KindRunning), "native bridge occupied")
	}
	var p bridge.Protector
	var owner *jvmProtector
	if protector != 0 {
		ref := C.dppass_hold_protector(env, protector)
		if ref == 0 {
			return status(env, byte(bridge.KindContract), "защитник сокетов не принят JNI (нет SocketProtector.protect)")
		}
		owner = &jvmProtector{ref: ref}
		p = owner
        if relayPort != 0 {
            bound := C.dppass_relay_bound_method(env, ref)
            if bound == nil {
                owner.release(env)
                return status(env, byte(bridge.KindContract), "personal relay callback unavailable")
            }
            p = jvmRelayProtector{jvmProtector: owner, port:relayPort, bound:bound}
        }
	}
	tun := bridge.Tun{FD: int(tunFd), MTU: int(tunMtu)}
	cfg := bytesOf(env, config)
	defer clear(cfg)
	var err error
	if initial == nil {
		err = bridge.Start(cfg, tun, p)
	} else {
		err = bridge.StartWithServiceAdmission(cfg, tun, p, initial)
	}
	if err != nil {
		if owner != nil {
			owner.release(env)
		}
		return statusOf(env, err)
	}
	session = owner
	return status(env, statusOK, "")
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartVerifiedWorker
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartVerifiedWorker(
	env *C.JNIEnv, _ C.jclass, config C.jbyteArray, payload C.jbyteArray, executable C.jbyteArray, digest C.jbyteArray,
	tunFd C.jint, tunMtu C.jint, protector C.jobject,
) C.jbyteArray {
	return startVerifiedWorker(env, config, payload, executable, digest, tunFd, tunMtu, protector, nil)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartVerifiedWorkerWithServiceAdmission
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStartVerifiedWorkerWithServiceAdmission(
	env *C.JNIEnv, _ C.jclass, config C.jbyteArray, payload C.jbyteArray, executable C.jbyteArray, digest C.jbyteArray,
	tunFd C.jint, tunMtu C.jint, protector C.jobject, policy C.jbyteArray,
) C.jbyteArray {
	if n := C.dppass_length(env, policy); n <= 0 || n > 2*1024*1024 {
		return status(env, byte(bridge.KindConfig), "worker: invalid initial policy size")
	}
	initial := bytesOf(env, policy)
	defer clear(initial)
	return startVerifiedWorker(env, config, payload, executable, digest, tunFd, tunMtu, protector, initial)
}

func startVerifiedWorker(
	env *C.JNIEnv, config C.jbyteArray, payload C.jbyteArray, executable C.jbyteArray, digest C.jbyteArray,
	tunFd C.jint, tunMtu C.jint, protector C.jobject, initial []byte,
) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker!=nil || bridge.Occupied() {
		return status(env, byte(bridge.KindRunning), "worker: native bridge occupied")
	}
	cn, pn, en := C.dppass_length(env, config), C.dppass_length(env, payload), C.dppass_length(env, executable)
	if cn <= 0 || cn > 4*1024*1024 || pn <= 0 || pn > 256*1024 ||
		en <= 0 || en > 4096 || C.dppass_length(env, digest) != 32 || protector == 0 {
		return status(env, byte(bridge.KindContract), "worker: invalid JNI parameters")
	}
	ref := C.dppass_hold_protector(env, protector)
	if ref == 0 {
		return status(env, byte(bridge.KindContract), "worker: protector not accepted")
	}
	owner := &jvmProtector{ref: ref}
	cfg, worker := bytesOf(env, config), bytesOf(env, payload)
	defer clear(cfg)
	defer clear(worker)
	tun := bridge.Tun{FD: int(tunFd), MTU: int(tunMtu)}
	path, hash := string(bytesOf(env, executable)), bytesOf(env, digest)
	var err error
	if initial != nil {
		err = bridge.StartVerifiedWorkerWithServiceAdmission(cfg, worker, path, hash, tun, owner, initial)
	} else {
		err = bridge.StartVerifiedWorker(cfg, worker, path, hash, tun, owner)
	}
	if err != nil {
		// Deny even a retained worker callback before deleting the ref.
		owner.release(env)
		var be *bridge.Error
		if errors.As(err, &be) {
			return status(env, byte(be.Kind), "worker: start rejected")
		}
		return status(env, byte(bridge.KindStart), "worker: start rejected")
	}
	session = owner
	return status(env, statusOK, "")
}

// Separate worker owner. jmu protects JNI references and exact retirement.
type personalVpnSupervisor interface {
	StartProtected(context.Context, []byte, func(int)bool) error
	Running() bool
	Snapshot(context.Context)([]byte,error)
	Stop(context.Context) error
}
var personalWorker personalVpnSupervisor
var personalOwner *jvmProtector

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnStart
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnStart(env *C.JNIEnv,_ C.jclass,payload C.jbyteArray,path C.jbyteArray,digest C.jbyteArray,protector C.jobject) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker!=nil || bridge.Occupied() {return status(env,byte(bridge.KindRunning),"personal VPN occupied")}
	if C.dppass_length(env,payload)<=0 || C.dppass_length(env,payload)>16384 || C.dppass_length(env,path)<=0 || C.dppass_length(env,path)>4096 || C.dppass_length(env,digest)!=32 || protector==0 {
		return status(env,byte(bridge.KindContract),"personal VPN invalid parameters")
	}
	worker,err:=newPersonalVpnSupervisor(string(bytesOf(env,path)),bytesOf(env,digest))
	if err!=nil {return status(env,byte(bridge.KindStart),"personal VPN unavailable")}
	ref:=C.dppass_hold_protector(env,protector)
	if ref==0{return status(env,byte(bridge.KindContract),"personal VPN protector unavailable")}
	owner := &jvmProtector{ref: ref}
	personalWorker,personalOwner=worker,owner
	cfg:=bytesOf(env,payload)
	defer clear(cfg)
	if err:=worker.StartProtected(context.Background(),cfg,owner.Protect);err!=nil{
		owner.gate.Retire()
		// Retain the JNI ref and owner until explicit Stop proves Wait,
		// including the failure path.
		return status(env,byte(bridge.KindStart),"personal VPN start refused")
	}
	return status(env,statusOK,"")
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnRunning
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnRunning(env *C.JNIEnv,_ C.jclass) C.jboolean {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker!=nil && personalWorker.Running(){return C.JNI_TRUE}
	return C.JNI_FALSE
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnSnapshot
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnSnapshot(env *C.JNIEnv,_ C.jclass) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker==nil{return 0}
	data,err:=personalWorker.Snapshot(context.Background())
	if err!=nil || len(data)<2 || len(data)>274{return 0}
	return newBytes(env,data)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnStop
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePersonalVpnStop(env *C.JNIEnv,_ C.jclass) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	if personalWorker==nil{return status(env,statusOK,"")}
	personalOwner.gate.Retire()
	if err:=personalWorker.Stop(context.Background());err!=nil{return status(env,byte(bridge.KindStart),"personal VPN retirement pending")}
	personalOwner.release(env)
	personalOwner=nil
	personalWorker=nil
	return status(env,statusOK,"")
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeRunning
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeRunning(env *C.JNIEnv, _ C.jclass) C.jboolean {
	if bridge.Running() { return C.JNI_TRUE }
	return C.JNI_FALSE
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStop
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeStop(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
	jmu.Lock()
	defer jmu.Unlock()
	err := bridge.Stop()
	if session != nil {
		session.release(env)
		session = nil
	}
	return statusOf(env, err)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTraffic
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeTraffic(env *C.JNIEnv, _ C.jclass) C.jlongArray {
	up, down, ok := bridge.Traffic()
	if !ok {
		return 0
	}
	return C.dppass_new_longs(env, C.jlong(up), C.jlong(down))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDisplayTraffic
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDisplayTraffic(env *C.JNIEnv, _ C.jclass) C.jlongArray {
    up, down, ok := bridge.DisplayTraffic()
    if !ok { return 0 }
    return C.dppass_new_longs(env, C.jlong(up), C.jlong(down))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePassiveQuality
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativePassiveQuality(env *C.JNIEnv, _ C.jclass) C.jlongArray {
	rtt, variation := bridge.PassiveQuality()
	return C.dppass_new_longs(env, C.jlong(rtt), C.jlong(variation))
}

// Эксперимент с началом соединения (D-116): сколько соединений получили приём
// и сколько ушли как есть, с запуска процесса.
//
//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDesyncStats
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDesyncStats(env *C.JNIEnv, _ C.jclass) C.jlongArray {
	applied, skipped := bridge.DesyncStats()
	return C.dppass_new_longs(env, C.jlong(applied), C.jlong(skipped))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeProbeZapret2Google
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeProbeZapret2Google(env *C.JNIEnv, _ C.jclass, strategy C.jbyteArray, targetID C.jbyteArray, timeoutMillis C.jint) C.jbyteArray {
    // IDs come from two fixed allowlists; arbitrary URLs are rejected.
    // Only status, bounded count and timings cross JNI.
    result := bridge.ProbeZapret2HTTPS(string(bytesOf(env, strategy)), string(bytesOf(env, targetID)),
        time.Duration(timeoutMillis)*time.Millisecond)
    return newBytes(env, result.Wire())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeZapret2Stages
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeZapret2Stages(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
    // v3: v2 counters followed by two native TLS plan counters.
    // No IP addresses or hostnames are serialized.
    values := bridge.Zapret2Stages()
    wire := make([]byte, 1, 1+8*len(values))
    wire[0] = 3
    for _, count := range values {
        wire = binary.BigEndian.AppendUint64(wire, uint64(count))
    }
    return newBytes(env, wire)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeLocalAutoStatus
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeLocalAutoStatus(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
    return newBytes(env, bridge.LocalAutoStatus())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeProbeDns
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeProbeDns(env *C.JNIEnv, _ C.jclass, target C.jbyteArray, timeoutMillis C.jint) C.jbyteArray {
	r := bridge.ProbeDNS(string(bytesOf(env, target)), time.Duration(timeoutMillis)*time.Millisecond)
	return dnsProbeWire(env, r)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDnsGeneration
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeDnsGeneration(env *C.JNIEnv, _ C.jclass) C.jlong {
	return C.jlong(bridge.DNSProbeGeneration())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSessionDns
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSessionDns(env *C.JNIEnv, _ C.jclass, generation C.jlong, target C.jbyteArray, timeoutMillis C.jint) C.jbyteArray {
	r := bridge.ProbeDNSForGeneration(int64(generation), string(bytesOf(env, target)), time.Duration(timeoutMillis)*time.Millisecond)
	return dnsProbeWire(env, r)
}

func dnsProbeWire(env *C.JNIEnv, r bridge.ProbeResult) C.jbyteArray {
	out := []byte{byte(r.Outcome)}
	out = binary.BigEndian.AppendUint32(out, uint32(min(r.Elapsed.Milliseconds(), 1<<31-1)))
	out = binary.BigEndian.AppendUint32(out, uint32(min(r.Received, 1<<31-1)))
	if r.Err != nil {
		out = append(out, r.Err.Error()...)
	}
	return newBytes(env, out)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceProbeToken
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceProbeToken(env *C.JNIEnv, _ C.jclass) C.jlong {
	return C.jlong(bridge.ServiceProbeToken())
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceProbe
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceProbe(env *C.JNIEnv, _ C.jclass, token C.jlong, host C.jbyteArray, maxBytes C.jint, timeoutMillis C.jint) C.jbyteArray {
	if n := C.dppass_length(env, host); n <= 0 || n > 253 {
		return newBytes(env, []byte{1, 0, 0, 0, 0, 0, 0, 0, 0})
	}
	r := bridge.ProbeServiceHTTPS(int64(token), string(bytesOf(env, host)), int(maxBytes), time.Duration(timeoutMillis)*time.Millisecond)
	return serviceProbeWire(env, r)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetServiceRoute
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetServiceRoute(env *C.JNIEnv, _ C.jclass, token C.jlong, host C.jbyteArray, slot C.jint, ttlMillis C.jint) C.jbyteArray {
	if n := C.dppass_length(env, host); n <= 0 || n > 253 {
		return statusOf(env, bridge.SetServiceRoute(0, "", -1, 0))
	}
	return statusOf(env, bridge.SetServiceRoute(int64(token), string(bytesOf(env, host)), int(slot), time.Duration(ttlMillis)*time.Millisecond))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeClearServiceRoutes
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeClearServiceRoutes(env *C.JNIEnv, _ C.jclass, token C.jlong) C.jbyteArray {
	return statusOf(env, bridge.ClearServiceRoutes(int64(token)))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceCandidateProbe
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeServiceCandidateProbe(env *C.JNIEnv, _ C.jclass, token C.jlong, slot C.jint, host C.jbyteArray, maxBytes C.jint, timeoutMillis C.jint) C.jbyteArray {
	if n := C.dppass_length(env, host); n <= 0 || n > 253 {
		return newBytes(env, []byte{1, 0, 0, 0, 0, 0, 0, 0, 0})
	}
	r := bridge.ProbeServiceCandidateHTTPS(int64(token), string(bytesOf(env, host)), int(slot), int(maxBytes), time.Duration(timeoutMillis)*time.Millisecond)
	return serviceProbeWire(env, r)
}

func serviceProbeWire(env *C.JNIEnv, r bridge.ServiceProbeResult) C.jbyteArray {
	status := byte(1)
	if r.Verified { status = 0 }
	out := []byte{status}
	out = binary.BigEndian.AppendUint32(out, uint32(min(max(r.Elapsed.Milliseconds(), 1), 1<<31-1)))
	out = binary.BigEndian.AppendUint32(out, uint32(r.Bytes))
	return newBytes(env, out)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSpeedTest
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSpeedTest(env *C.JNIEnv, _ C.jclass, target C.jbyteArray, pings C.jint, maxBytes C.jlong, maxTimeMillis C.jint, timeoutMillis C.jint) C.jbyteArray {
	r := bridge.SpeedTest(string(bytesOf(env, target)), int(pings), int64(maxBytes),
		time.Duration(maxTimeMillis)*time.Millisecond, time.Duration(timeoutMillis)*time.Millisecond)
	micros := func(d time.Duration) uint32 { return uint32(min(d.Microseconds(), 1<<32-1)) }
	out := []byte{byte(r.Outcome), byte(min(len(r.Pings), 255))}
	for _, p := range r.Pings[:min(len(r.Pings), 255)] {
		out = binary.BigEndian.AppendUint32(out, micros(p))
	}
	out = binary.BigEndian.AppendUint64(out, uint64(max(r.Received, 0)))
	out = binary.BigEndian.AppendUint32(out, micros(r.Transfer))
	out = binary.BigEndian.AppendUint32(out, micros(r.LastByte))
	if r.Err != nil {
		out = append(out, r.Err.Error()...)
	}
	return newBytes(env, out)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeGeoMatch
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeGeoMatch(env *C.JNIEnv, _ C.jclass, kind C.jint, code C.jbyteArray, value C.jbyteArray) C.jbyteArray {
	ok, err := bridge.GeoMatch(bridge.GeoKind(kind), string(bytesOf(env, code)), bytesOf(env, value))
	if err != nil {
		return statusOf(env, err)
	}
	match := byte(0)
	if ok {
		match = 1
	}
	return newBytes(env, []byte{statusOK, match})
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeConnTracking
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeConnTracking(env *C.JNIEnv, cls C.jclass, on C.jboolean) {
	bridge.SetConnTracking(on != 0)
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeConnections
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeConnections(env *C.JNIEnv, _ C.jclass) C.jbyteArray {
	lines, enabled, skipped := bridge.ConnSnapshot()
	on := "0"
	if enabled {
		on = "1"
	}
	var b strings.Builder
	b.WriteString("v1\t" + on + "\t" + strconv.FormatUint(skipped, 10))
	for _, l := range lines {
		b.WriteByte('\n')
		b.WriteString(l)
	}
	return newBytes(env, []byte(b.String()))
}

//export Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetServiceAdmission
func Java_com_dpsmpx_dppass_engine_xray_XrayJni_nativeSetServiceAdmission(env *C.JNIEnv, _ C.jclass, policy C.jbyteArray) C.jbyteArray {
	if n := C.dppass_length(env, policy); n <= 0 || n > 2*1024*1024 {
		return statusOf(env, bridge.SetServiceAdmission(nil))
	}
	return statusOf(env, bridge.SetServiceAdmission(bytesOf(env, policy)))
}
