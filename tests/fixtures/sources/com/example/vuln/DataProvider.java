package com.example.vuln;

import android.content.ContentProvider;
import android.content.UriMatcher;

public class DataProvider extends ContentProvider {
    private static final UriMatcher MATCHER = new UriMatcher(-1);

    static {
        MATCHER.addURI("com.example.vuln.data", "users", 1);
        MATCHER.addURI("com.example.vuln.data", "users/#", 2);
    }
}
