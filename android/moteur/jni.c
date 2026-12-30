/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2021 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 *
 * Repris de tunnel/tools/libwg-go/jni.c, dans wireguard-android. Modifié pour Tunnel : fonctions de
 * Moteur.kt, et question posée à Android sur le propriétaire d'une connexion.
 */

#include <jni.h>
#include "_cgo_export.h"

static JavaVM *vm;
static jclass moteur;
static jmethodID demande;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *jvm, void *reserve)
{
	JNIEnv *env;
	vm = jvm;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
		return JNI_ERR;
	jclass classe = (*env)->FindClass(env, "com/loucaslbp/tunnel/Moteur");
	if (!classe)
		return JNI_ERR;
	moteur = (*env)->NewGlobalRef(env, classe);
	demande = (*env)->GetStaticMethodID(env, moteur, "proprietaire", "(I[BI[BI)I");
	return demande ? JNI_VERSION_1_6 : JNI_ERR;
}

/* Appelée depuis un fil de Go, inconnu de Java : il faut l'y attacher le temps de la question. */
int proprietaire(int protocole, const void *source, int port_source, const void *destination,
		 int port_destination, int taille)
{
	JNIEnv *env;
	jint uid = -1;
	if ((*vm)->AttachCurrentThread(vm, (void *)&env, NULL) != JNI_OK)
		return uid;
	jbyteArray de = (*env)->NewByteArray(env, taille);
	jbyteArray vers = (*env)->NewByteArray(env, taille);
	if (de && vers) {
		(*env)->SetByteArrayRegion(env, de, 0, taille, source);
		(*env)->SetByteArrayRegion(env, vers, 0, taille, destination);
		uid = (*env)->CallStaticIntMethod(env, moteur, demande, protocole, de, port_source, vers,
						  port_destination);
	}
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		uid = -1;
	}
	(*vm)->DetachCurrentThread(vm);
	return uid;
}

JNIEXPORT jboolean JNICALL Java_com_loucaslbp_tunnel_Moteur_demarrer(JNIEnv *env, jobject o, jint tun)
{
	return moteurDemarrer(tun);
}

JNIEXPORT void JNICALL Java_com_loucaslbp_tunnel_Moteur_arreter(JNIEnv *env, jobject o)
{
	moteurArreter();
}

JNIEXPORT jboolean JNICALL Java_com_loucaslbp_tunnel_Moteur_configurer(JNIEnv *env, jobject o, jstring config,
								      jboolean autre_serveur)
{
	const char *texte = (*env)->GetStringUTFChars(env, config, 0);
	GoString copie = { texte, (*env)->GetStringUTFLength(env, config) };
	jboolean fait = moteurConfigurer(copie, autre_serveur);
	(*env)->ReleaseStringUTFChars(env, config, texte);
	return fait;
}

JNIEXPORT jboolean JNICALL Java_com_loucaslbp_tunnel_Moteur_demarrerMaison(JNIEnv *env, jobject o)
{
	return moteurDemarrerMaison();
}

JNIEXPORT jboolean JNICALL Java_com_loucaslbp_tunnel_Moteur_configurerMaison(JNIEnv *env, jobject o, jstring config,
									    jstring adresses)
{
	const char *c = (*env)->GetStringUTFChars(env, config, 0), *a = (*env)->GetStringUTFChars(env, adresses, 0);
	GoString config_go = { c, (*env)->GetStringUTFLength(env, config) };
	GoString adresses_go = { a, (*env)->GetStringUTFLength(env, adresses) };
	jboolean fait = moteurConfigurerMaison(config_go, adresses_go);
	(*env)->ReleaseStringUTFChars(env, config, c);
	(*env)->ReleaseStringUTFChars(env, adresses, a);
	return fait;
}

JNIEXPORT void JNICALL Java_com_loucaslbp_tunnel_Moteur_arreterMaison(JNIEnv *env, jobject o)
{
	moteurArreterMaison();
}

JNIEXPORT jboolean JNICALL Java_com_loucaslbp_tunnel_Moteur_maisonRepond(JNIEnv *env, jobject o)
{
	return moteurMaisonRepond();
}

JNIEXPORT jint JNICALL Java_com_loucaslbp_tunnel_Moteur_prise(JNIEnv *env, jobject o, jboolean v6, jboolean maison)
{
	return moteurPrise(v6, maison);
}

JNIEXPORT jlong JNICALL Java_com_loucaslbp_tunnel_Moteur_octets(JNIEnv *env, jobject o)
{
	return moteurOctets();
}

JNIEXPORT void JNICALL Java_com_loucaslbp_tunnel_Moteur_couper(JNIEnv *env, jobject o, jintArray uids)
{
	jint *liste = (*env)->GetIntArrayElements(env, uids, 0);
	moteurCouper(liste, (*env)->GetArrayLength(env, uids));
	(*env)->ReleaseIntArrayElements(env, uids, liste, JNI_ABORT);
}
