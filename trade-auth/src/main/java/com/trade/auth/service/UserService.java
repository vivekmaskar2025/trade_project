package com.trade.auth.service;

import org.springframework.stereotype.Service;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class UserService {
    private final ConcurrentHashMap<String,String> users = new ConcurrentHashMap<>();
    public UserService(){
        users.put("admin","password"); // demo; hash in prod
    }
    public boolean validate(String u, String p){
        return u!=null && p!=null && p.equals(users.get(u));
    }
    public void register(String u, String p){ users.put(u,p); }
}
