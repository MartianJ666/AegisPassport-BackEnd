package io.aegis.passport.integration;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Register check names once. Only explicitly selected adapters may create and deliver new work. */
final class DeliveryApps {
    private DeliveryApps() {}

    static final Map<String,List<String>> CHECKS=Map.of(
            "gitea",List.of("sessions","personalTokens","sshKeys"),
            "pan",List.of("sessions","shareLinks","writeAccess"),
            "dzzoffice",List.of("sessions","collaboration","editing"));

    static List<String> parse(String csv) {
        if(csv.isBlank())return List.of();
        var selected=new LinkedHashSet<String>();
        for(String value:csv.split(",",-1)) {
            String app=value.strip();
            if(!CHECKS.containsKey(app))
                throw new IllegalArgumentException("passport.delivery.apps must list supported adapters from "+CHECKS.keySet());
            selected.add(app);
        }
        return List.copyOf(selected);
    }
}
