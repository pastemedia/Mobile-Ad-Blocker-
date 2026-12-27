#include <jni.h>
#include "_cgo_export.h"
JNIEXPORT jlong JNICALL Java_dev_adshield_Relay_begin(JNIEnv *env,jobject self){return beginRelay();}
JNIEXPORT void JNICALL Java_dev_adshield_Relay_stop(JNIEnv *env,jobject self,jlong h){stopRelay(h);}
JNIEXPORT void JNICALL Java_dev_adshield_Relay_end(JNIEnv *env,jobject self,jlong h){endRelay(h);}
JNIEXPORT void JNICALL Java_dev_adshield_Relay_send(JNIEnv *env,jobject self,jlong h,jbyteArray frame,jint length){
 if(frame==NULL||length<=0||length>1500)return;
 jsize cap=(*env)->GetArrayLength(env,frame);
 if(length>cap)return;
 jbyte data[1500];
 (*env)->GetByteArrayRegion(env,frame,0,length,data);
 sendFrame(h,data,(int)length);
}
JNIEXPORT jint JNICALL Java_dev_adshield_Relay_receive(JNIEnv *env,jobject self,jlong h,jbyteArray frame){
 if(frame==NULL)return 0;
 jsize cap=(*env)->GetArrayLength(env,frame);
 if(cap<=0)return 0;
 jbyte data[1500];
 int max=cap<1500?(int)cap:1500;
 int n=receiveFrame(h,data,max);
 if(n>0&&n<=max)(*env)->SetByteArrayRegion(env,frame,0,n,data);
 return n;
}
