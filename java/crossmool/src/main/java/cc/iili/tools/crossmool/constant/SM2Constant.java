package cc.iili.tools.crossmool.constant;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

public class SM2Constant {
    public static final String CURVE_NAME_SM2 = "sm2p256v1";
    /**
     * ASN.1 object identifier of the SM2 elliptic curve (sm2p256v1), as used in
     * X.509 SubjectPublicKeyInfo and PKCS#8 PrivateKeyInfo DER structures.
     *
     * <p>This string is the single source of truth for the SM2 curve OID: every curve
     * check in this library compares against {@link #CURVE_OID_SM2_ASN1} (built from this
     * string) instead of hard-coding the dotted value again.
     */
    public static final String CURVE_OID_SM2 = "1.2.156.10197.1.301";
    /**
     * {@link #CURVE_OID_SM2} in decoded ASN.1 form, the form compared against
     * AlgorithmIdentifier parameters of X.509 / PKCS#8 DER keys.
     */
    public static final ASN1ObjectIdentifier CURVE_OID_SM2_ASN1 = new ASN1ObjectIdentifier(CURVE_OID_SM2);
    public static final String ALGORITHM = "EC";
    public static final String PROVIDER = "BC";
    
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String CIPHER_PUBLIC_KEY_BASE64 = "MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEO4gVFPrTdWaMRocy/GuyjUZYdbdsqzfcvrtjkCoTVfBSXVWElN6uj91ZxsiszlzQ3JxTYxLKd3sy6EWNuS22+g==";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String CIPHER_PRIVATE_KEY_BASE64 = "MIGTAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBHkwdwIBAQQgLtLT8TS7TpI1t6JhId5PiZ7yI+DwNDWwXY54yyb89SmgCgYIKoEcz1UBgi2hRANCAAQ7iBUU+tN1ZoxGhzL8a7KNRlh1t2yrN9y+u2OQKhNV8FJdVYSU3q6P3VnGyKzOXNDcnFNjEsp3ezLoRY25Lbb6";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String SIGN_PRIVATE_KEY_BASE64 = "MIGTAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBHkwdwIBAQQghdEmDD4sgxQXfrDeGoHITWChGHSld/gV/ctXpxxNBTmgCgYIKoEcz1UBgi2hRANCAARmzTOQXN3qPrgm4pIy80fyorg5IK4FRAfabNl1X9/kFnTbwEcbFn+5kz1KGqb6sSCQnS8NuyveW5aFIASRhsuE";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String SIGN_PUBLIC_KEY_BASE64 = "MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEZs0zkFzd6j64JuKSMvNH8qK4OSCuBUQH2mzZdV/f5BZ028BHGxZ/uZM9Shqm+rEgkJ0vDbsr3luWhSAEkYbLhA==";
    
    
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String CIPHER_PUBLIC_KEY_HEX = "3059301306072a8648ce3d020106082a811ccf5501822d03420004873ec94bca48965945db80a0555df1a1f4adef6b10794cab0be78bb089f253e616c529e8a62e5dd1100e0fe55220fd30e525051949e27c87d9b5293d3c771e39";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String CIPHER_PRIVATE_KEY_HEX = "308193020100301306072a8648ce3d020106082a811ccf5501822d047930770201010420dfdff073ab251f82790b40a1c2858150eb9f574c5b38a987c667c96e4e6b40e7a00a06082a811ccf5501822da14403420004873ec94bca48965945db80a0555df1a1f4adef6b10794cab0be78bb089f253e616c529e8a62e5dd1100e0fe55220fd30e525051949e27c87d9b5293d3c771e39";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String SIGN_PRIVATE_KEY_HEX = "308193020100301306072a8648ce3d020106082a811ccf5501822d047930770201010420cb78a6a58d56e61b3d730f1572677a0cfa08071f571f0716ce4fce156243a006a00a06082a811ccf5501822da14403420004b053b1c107374e179e1c944821229f1c11e81e7559fa783e9712b56eac1ec50086e4ebc94cbbcefef719b9e4df711001660af45a0753ce062a30018cfb9a497b";
    /**
     * @deprecated do not suggest to use these test keys in production environment.
     */
    @Deprecated
    public static final String SIGN_PUBLIC_KEY_HEX = "3059301306072a8648ce3d020106082a811ccf5501822d03420004b053b1c107374e179e1c944821229f1c11e81e7559fa783e9712b56eac1ec50086e4ebc94cbbcefef719b9e4df711001660af45a0753ce062a30018cfb9a497b";
    /**
     * @deprecated do not use this in production environment.
     */
    @Deprecated
    public static final String SM2_TEST_STRING = "您好，我是SM2算法測試數據，包括简体中文，繁體中文，English三种文字，you can use me for a test!"; 

}
