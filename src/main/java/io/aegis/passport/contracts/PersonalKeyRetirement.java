package io.aegis.passport.contracts;

/** Retire a departing account's personal keys in the lifecycle transaction. */
public interface PersonalKeyRetirement {
    void retirePersonal(Long uid);
}
