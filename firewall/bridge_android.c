#include <jni.h>
#include "_cgo_export.h"
JNIEXPORT jlong JNICALL Java_dev_adshield_Relay_begin(JNIEnv *env,jobject self){return beginRelay();}
JNIEXPORT void JNICALL Java_dev_adshield_Relay_end(JNIEnv *env,jobject self,jlong h){endRelay(h);}
JNIEXPORT void JNICALL Java_dev_adshield_Relay_send(JNIEnv *env,jobject self,jlong h,jbyteArray frame){
 jbyte data[1500];
 int size=(*env)->GetArrayLength(env,frame);
 if(size>1500)return;
 (*env)->GetByteArrayRegion(env,frame,0,size,data);
 sendFrame(h,data,size);
}
JNIEXPORT jint JNICALL Java_dev_adshield_Relay_receive(JNIEnv *env,jobject self,jlong h,jbyteArray frame){
 jbyte data[1500];
 int n=receiveFrame(h,data,sizeof(data));
 if(n>0)(*env)->SetByteArrayRegion(env,frame,0,n,data);
 return n;
}
