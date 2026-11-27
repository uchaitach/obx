package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
)

func main() {
	httpAddr := flag.String("http", ":8080", "Mock OCP 4.x HTTP listen address")
	mysqlAddr := flag.String("mysql", ":2883", "Mock OBProxy/MySQL listen address")
	advHost := flag.String("advertise-host", "obsim", "OBProxy host advertised in OCP API responses")
	advPort := flag.Int("advertise-port", 2883, "OBProxy port advertised in OCP API responses")
	flag.Parse()

	if h := os.Getenv("OBSIM_HOST"); h != "" {
		*advHost = h
	}

	state := NewDefaultSimState(*advHost, *advPort)

	ln, err := net.Listen("tcp", *mysqlAddr)
	if err != nil {
		log.Fatalf("listen mysql %s failed: %v", *mysqlAddr, err)
	}
	go func() {
		log.Printf("obsim Mock OBProxy/OB listening on %s (advertised %s:%d)", *mysqlAddr, *advHost, *advPort)
		var connSeq uint32
		for {
			c, err := ln.Accept()
			if err != nil {
				log.Printf("accept error: %v", err)
				continue
			}
			id := atomic.AddUint32(&connSeq, 1)
			go state.ServeMySQLConn(c, id)
		}
	}()

	log.Printf("obsim Mock OCP 4.x listening on %s (AK=%s)", *httpAddr, state.AK)
	if err := http.ListenAndServe(*httpAddr, state.NewHTTPHandler()); err != nil {
		log.Fatalf("listen http %s failed: %v", *httpAddr, err)
	}
}
