package com.example.policy;

import java.util.List;

public class PolicyStrings {
    public static final List<String> DISABLED = List.of("MD5", "SHA1withRSA", "DESede", "RC4");
    public static final String HELP = "Avoid KeyPairGenerator.getInstance("DSA") in new services.";
}
